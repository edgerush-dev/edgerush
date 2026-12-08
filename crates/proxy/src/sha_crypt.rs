//! SHA-crypt, `$5$` and `$6$` (Ulrich Drepper's specification, "Unix crypt using SHA-256
//! and SHA-512"), over BoringSSL's SHA-256 and SHA-512: what a basic authentication's
//! password is hashed with and compared to ([03 §5](../../../docs/03-data-plane.md)), and
//! what `edgerush hash-password` writes. Every digest is made on the stack: a round costs
//! one hash and no allocation.

use edgerush_config::{Digest, PasswordHash};

/// The longest password hashed: SHA-crypt's work grows with a password's length, so a
/// longer one is refused unhashed, and what a wrong password costs a worker is bounded.
/// 128 bytes are the 64 characters NIST asks a verifier to take (SP 800-63B) in letters of
/// two bytes, Latin, Greek, Cyrillic, Arabic or Hebrew; 42 of three, as Chinese or Hindi.
pub const LONGEST_PASSWORD: usize = 128;

/// The longest salt SHA-crypt takes; a longer one is cut there, as the specification has
/// it.
const LONGEST_SALT: usize = 16;

/// SHA-crypt's rounds where a hash states none.
const DEFAULT_ROUNDS: u32 = 5000;

/// The characters SHA-crypt writes a hash in.
const ALPHABET: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// The order SHA-256's 32 bytes are written in, three at a time, the last two alone.
const SHA256_ORDER: [[usize; 3]; 10] = [
    [0, 10, 20],
    [21, 1, 11],
    [12, 22, 2],
    [3, 13, 23],
    [24, 4, 14],
    [15, 25, 5],
    [6, 16, 26],
    [27, 7, 17],
    [18, 28, 8],
    [9, 19, 29],
];

/// The order SHA-512's 64 bytes are written in, three at a time, the last alone.
const SHA512_ORDER: [[usize; 3]; 21] = [
    [0, 21, 42],
    [22, 43, 1],
    [44, 2, 23],
    [3, 24, 45],
    [25, 46, 4],
    [47, 5, 26],
    [6, 27, 48],
    [28, 49, 7],
    [50, 8, 29],
    [9, 30, 51],
    [31, 52, 10],
    [53, 11, 32],
    [12, 33, 54],
    [34, 55, 13],
    [56, 14, 35],
    [15, 36, 57],
    [37, 58, 16],
    [59, 17, 38],
    [18, 39, 60],
    [40, 61, 19],
    [62, 20, 41],
];

/// A digest made on the stack, as SHA-crypt uses one.
trait Sha {
    /// Its length, in bytes.
    const LENGTH: usize;
    fn new() -> Self;
    fn update(&mut self, bytes: &[u8]);
    /// Its digest, in the first [`LENGTH`](Self::LENGTH) bytes of `out`.
    fn finish_into(self, out: &mut [u8; 64]);
}

impl Sha for boring::sha::Sha256 {
    const LENGTH: usize = 32;
    fn new() -> Self {
        Self::new()
    }
    fn update(&mut self, bytes: &[u8]) {
        Self::update(self, bytes);
    }
    fn finish_into(self, out: &mut [u8; 64]) {
        out[..32].copy_from_slice(&self.finish());
    }
}

impl Sha for boring::sha::Sha512 {
    const LENGTH: usize = 64;
    fn new() -> Self {
        Self::new()
    }
    fn update(&mut self, bytes: &[u8]) {
        Self::update(self, bytes);
    }
    fn finish_into(self, out: &mut [u8; 64]) {
        out.copy_from_slice(&self.finish());
    }
}

/// SHA-crypt's digest of `password` under `salt` and `rounds`, with `H`: its
/// [`Sha::LENGTH`] bytes, in the first of `out`. `password` is at most
/// [`LONGEST_PASSWORD`] bytes and `salt` at most 16: the caller cuts or refuses longer.
fn crypt<H: Sha>(password: &[u8], salt: &[u8], rounds: u32, out: &mut [u8; 64]) {
    let length = H::LENGTH;
    // Digest B: the password, the salt, the password.
    let mut b = [0; 64];
    let mut hasher = H::new();
    hasher.update(password);
    hasher.update(salt);
    hasher.update(password);
    hasher.finish_into(&mut b);
    let b = &b[..length];
    // Digest A: the password, the salt, B for each whole digest's length of the password
    // and as much of it as the rest is long, then, for each bit of the password's length
    // from the lowest, B for a 1 and the password for a 0.
    let mut a = [0; 64];
    let mut hasher = H::new();
    hasher.update(password);
    hasher.update(salt);
    let mut left = password.len();
    while left > length {
        hasher.update(b);
        left -= length;
    }
    hasher.update(&b[..left]);
    let mut bits = password.len();
    while bits > 0 {
        if bits & 1 == 1 {
            hasher.update(b);
        } else {
            hasher.update(password);
        }
        bits >>= 1;
    }
    hasher.finish_into(&mut a);
    // P: the digest of the password as many times as it is long, repeated to its length.
    let mut dp = [0; 64];
    let mut hasher = H::new();
    for _ in 0..password.len() {
        hasher.update(password);
    }
    hasher.finish_into(&mut dp);
    let mut p = [0; LONGEST_PASSWORD];
    let p = &mut p[..password.len()];
    for (at, byte) in p.iter_mut().enumerate() {
        *byte = dp[at % length];
    }
    // S: the digest of the salt 16 times and as many more as A's first byte, repeated to
    // the salt's length.
    let mut ds = [0; 64];
    let mut hasher = H::new();
    for _ in 0..16 + usize::from(a[0]) {
        hasher.update(salt);
    }
    hasher.finish_into(&mut ds);
    let s = &ds[..salt.len()];
    // The rounds, each over the last's digest.
    let mut c = a;
    for round in 0..rounds {
        let mut hasher = H::new();
        if round & 1 == 1 {
            hasher.update(p);
        } else {
            hasher.update(&c[..length]);
        }
        if round % 3 != 0 {
            hasher.update(s);
        }
        if round % 7 != 0 {
            hasher.update(p);
        }
        if round & 1 == 1 {
            hasher.update(&c[..length]);
        } else {
            hasher.update(p);
        }
        hasher.finish_into(&mut c);
    }
    *out = c;
}

/// Writes `digest`'s bytes in SHA-crypt's alphabet and order into `out`: its
/// [`Digest::hash_length`] characters.
fn write(digest: Digest, bytes: &[u8; 64], out: &mut [u8; 86]) {
    let mut at = 0;
    let mut put = |high: u8, middle: u8, low: u8, count: usize| {
        let mut word = (u32::from(high) << 16) | (u32::from(middle) << 8) | u32::from(low);
        for _ in 0..count {
            out[at] = ALPHABET[(word & 0x3f) as usize];
            word >>= 6;
            at += 1;
        }
    };
    match digest {
        Digest::Sha256 => {
            for [high, middle, low] in SHA256_ORDER {
                put(bytes[high], bytes[middle], bytes[low], 4);
            }
            put(0, bytes[31], bytes[30], 3);
        }
        Digest::Sha512 => {
            for [high, middle, low] in SHA512_ORDER {
                put(bytes[high], bytes[middle], bytes[low], 4);
            }
            put(0, 0, bytes[63], 2);
        }
    }
}

/// The hash SHA-crypt makes of `password` with `digest`, under `salt`, cut to 16 bytes, and
/// `rounds`, as it writes it, into `out`: the first [`Digest::hash_length`] bytes. A
/// password longer than [`LONGEST_PASSWORD`] is not hashed: `false`.
fn hash_into(
    digest: Digest,
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    out: &mut [u8; 86],
) -> bool {
    if password.len() > LONGEST_PASSWORD {
        return false;
    }
    let salt = &salt[..salt.len().min(LONGEST_SALT)];
    let mut bytes = [0; 64];
    match digest {
        Digest::Sha256 => crypt::<boring::sha::Sha256>(password, salt, rounds, &mut bytes),
        Digest::Sha512 => crypt::<boring::sha::Sha512>(password, salt, rounds, &mut bytes),
    }
    write(digest, &bytes, out);
    true
}

/// Whether `password` is the one `hash` was made of, the hashes compared in constant
/// time. A password longer than [`LONGEST_PASSWORD`] is not hashed, and is not it.
pub(crate) fn matches(hash: &PasswordHash, password: &[u8]) -> bool {
    let mut made = [0; 86];
    if !hash_into(
        hash.digest,
        password,
        hash.salt.as_bytes(),
        hash.rounds,
        &mut made,
    ) {
        return false;
    }
    let length = hash.digest.hash_length();
    boring::memcmp::eq(&made[..length], hash.hash.as_bytes())
}

/// The line SHA-crypt writes for `password` with `digest`, `salt` (16 bytes at most, of
/// its alphabet) and `rounds`: `$6$`, `rounds=N$` unless they are 5,000, the salt, `$`
/// and the hash. None for a password longer than [`LONGEST_PASSWORD`].
#[must_use]
pub fn line(digest: Digest, password: &[u8], salt: &str, rounds: u32) -> Option<String> {
    let mut made = [0; 86];
    if !hash_into(digest, password, salt.as_bytes(), rounds, &mut made) {
        return None;
    }
    let salt = salt.get(..salt.len().min(LONGEST_SALT)).unwrap_or(salt);
    let hash = std::str::from_utf8(&made[..digest.hash_length()]).ok()?;
    let rounds = if rounds == DEFAULT_ROUNDS {
        String::new()
    } else {
        format!("rounds={rounds}$")
    };
    Some(format!("{}{rounds}{salt}${hash}", digest.prefix()))
}

/// A salt of 16 of SHA-crypt's characters, from 16 of BoringSSL's random bytes.
///
/// # Errors
///
/// BoringSSL's, where it has no random bytes to give.
pub fn random_salt() -> Result<String, boring::error::ErrorStack> {
    let mut random = [0; 16];
    boring::rand::rand_bytes(&mut random)?;
    Ok(salt(random))
}

/// A salt of 16 of SHA-crypt's characters, from `random` bytes.
#[must_use]
pub fn salt(random: [u8; 16]) -> String {
    random
        .iter()
        .map(|byte| char::from(ALPHABET[usize::from(byte & 0x3f)]))
        .collect()
}

#[cfg(test)]
mod tests;
