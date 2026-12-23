//! Rabet 3: signed, sender-hidden, hybrid post-quantum file encryption.
//!
//! See `SPEC.md` for the format. This crate implements no cryptographic
//! primitive itself: KEMs and signatures come from liboqs, X448 from
//! OpenSSL, and hashing, HKDF, AEADs and Argon2id from RustCrypto.
//!
//! **Not audited.** Read the README before relying on it.

#![deny(unsafe_code)]

pub mod aead;
pub mod format;
pub mod identity;
pub mod kdf;
pub mod keyfile;
pub mod oqs;
pub mod pad;
mod unassigned;

pub use format::{open, seal, Opened, Policy, Sealed};
pub use identity::{Algorithms, Bundle, Identity};

use std::fmt;

#[derive(Debug)]
pub enum Error {
    /// The input is not a well-formed Rabet 3 object. Based on public data only.
    Format(&'static str),
    /// The file cannot be opened with this key and these senders, is damaged,
    /// or is forged. Deliberately says nothing more (SPEC §6.7).
    Open,
    /// Authentic, but rejected by the freshness rules.
    Replay(&'static str),
    /// Authentic and signed, but its contents are malformed.
    Corrupt(&'static str),
    /// The input changed size or contents while it was being read.
    InputChanged,
    TooLarge,
    KeyFile(&'static str),
    /// Missing or wrong passphrase.
    Passphrase,
    Backend(&'static str),
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Format(why) => write!(f, "not a valid Rabet 3 input: {why}"),
            Error::Open => write!(
                f,
                "cannot open: the file is not for this key, not from any of the given senders, damaged, or forged"
            ),
            Error::Replay(why) => write!(f, "rejected as a possible replay: {why}"),
            Error::Corrupt(why) => write!(f, "malformed or changed during reading: {why}"),
            Error::InputChanged => write!(f, "the input changed while it was being read"),
            Error::TooLarge => write!(f, "message larger than 1 TiB"),
            Error::KeyFile(why) => write!(f, "key file: {why}"),
            Error::Passphrase => write!(f, "wrong or missing passphrase"),
            Error::Backend(why) => write!(f, "crypto backend: {why}"),
            Error::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

/// Fill `buf` from the operating system's CSPRNG. All randomness in Rabet
/// comes from there: liboqs is switched to it too (see `oqs::init`).
pub fn random(buf: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(buf).map_err(|_| Error::Backend("operating system RNG failed"))
}
