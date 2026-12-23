//! Key files: an identity secret, optionally sealed under an Argon2id
//! passphrase key (SPEC §5.4).

use argon2::{Algorithm, Argon2, Block, Params, Version};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::aead::Cascade;
use crate::identity::{Algorithms, Identity};
use crate::kdf::dk;
use crate::unassigned::UNASSIGNED_13;
use crate::Error;

const MAGIC: &[u8; 8] = b"RABET3KF";
const MODE_PLAIN: u8 = 0;
const MODE_ARGON2ID: u8 = 1;
const PARAMS_LEN: usize = 8 + 1 + 4 + 4 + 4 + 32;

/// Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cost {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Cost {
    /// RFC 9106 first recommendation: 2 GiB, one pass, four lanes.
    pub const STRONG: Cost = Cost {
        m_kib: 2 * 1024 * 1024,
        t: 1,
        p: 4,
    };
    /// RFC 9106 second recommendation: 64 MiB, three passes, four lanes.
    pub const MODERATE: Cost = Cost {
        m_kib: 64 * 1024,
        t: 3,
        p: 4,
    };

    /// Limits enforced when *reading*, so a hostile key file cannot demand
    /// unbounded memory or time.
    fn within_caps(self) -> bool {
        (1..=64).contains(&self.p)
            && (1..=64).contains(&self.t)
            && self.m_kib >= 8 * self.p
            && self.m_kib <= 8 * 1024 * 1024
    }

    /// The minimum enforced when *writing*.
    pub fn meets_floor(self) -> bool {
        (self.m_kib >= 2 * 1024 * 1024 && self.t >= 1) || (self.m_kib >= 64 * 1024 && self.t >= 3)
    }
}

fn stretch(passphrase: &str, salt: &[u8], cost: Cost) -> Result<Zeroizing<Vec<u8>>, Error> {
    // Normalise into a buffer reserved up front, so growth never leaves a
    // freed partial copy. NFC expands UTF-8 by at most a factor of three.
    let mut normalized = Zeroizing::new(String::with_capacity(3 * passphrase.len() + 4));
    let capacity = normalized.capacity();
    for c in passphrase.nfc() {
        normalized.push(c);
    }
    debug_assert_eq!(normalized.capacity(), capacity);
    let params = Params::new(cost.m_kib, cost.t, cost.p, Some(64))
        .map_err(|_| Error::KeyFile("invalid Argon2id parameters"))?;
    // The working memory is derived from the passphrase and the library does
    // not wipe its own, so supply it here and wipe it on every path.
    let failed = Error::KeyFile("Argon2id failed (not enough memory?)");
    let blocks = params.block_count();
    let mut memory: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    if memory.try_reserve_exact(blocks).is_err() {
        return Err(failed);
    }
    memory.resize(blocks, Block::new());
    let mut out = Zeroizing::new(vec![0u8; 64]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(normalized.as_bytes(), salt, &mut out, &mut memory[..])
        .map_err(|_| failed)?;
    drop(memory);
    Ok(dk(&out, b"", 64, b"rabet3/keyfile"))
}

/// Whether a passphrase normalises the same way under Unicode 13.0 and every
/// later version (SPEC §5.4). Unicode guarantees that for text made only of
/// characters that were already assigned, so anything newer is refused, as is
/// anything above U+FFFF.
pub fn portable_passphrase(passphrase: &str) -> bool {
    passphrase.chars().all(|c| {
        u16::try_from(c as u32).is_ok_and(|c| {
            let next = UNASSIGNED_13.partition_point(|&(first, _)| first <= c);
            next == 0 || UNASSIGNED_13[next - 1].1 < c
        })
    })
}

/// Serialise an identity. `None` writes it unprotected.
pub fn seal_identity(id: &Identity, protection: Option<(&str, Cost)>) -> Result<Vec<u8>, Error> {
    let mut out = MAGIC.to_vec();
    match protection {
        None => {
            out.push(MODE_PLAIN);
            out.extend_from_slice(id.as_bytes());
        }
        Some((passphrase, cost)) => {
            if !cost.meets_floor() || !cost.within_caps() {
                return Err(Error::KeyFile(
                    "Argon2id cost is below the RFC 9106 floor or above the caps",
                ));
            }
            if passphrase.is_empty() {
                return Err(Error::KeyFile("empty passphrase"));
            }
            if !portable_passphrase(passphrase) {
                return Err(Error::KeyFile(
                    "passphrase contains emoji, very new or unassigned characters, which \
                     other systems may read differently",
                ));
            }
            let mut salt = [0u8; 32];
            crate::random(&mut salt)?;
            out.push(MODE_ARGON2ID);
            out.extend_from_slice(&cost.m_kib.to_be_bytes());
            out.extend_from_slice(&cost.t.to_be_bytes());
            out.extend_from_slice(&cost.p.to_be_bytes());
            out.extend_from_slice(&salt);
            let key = stretch(passphrase, &salt, cost)?;
            let sealed = Cascade::new(&key).seal(0, id.as_bytes(), &out);
            out.extend_from_slice(&sealed);
        }
    }
    Ok(out)
}

/// Whether a key file needs a passphrase, and its cost if so.
pub fn inspect(bytes: &[u8]) -> Result<Option<Cost>, Error> {
    if bytes.len() < 9 || &bytes[..8] != MAGIC {
        return Err(Error::KeyFile("not a Rabet 3 key file"));
    }
    match bytes[8] {
        MODE_PLAIN => Ok(None),
        MODE_ARGON2ID if bytes.len() >= PARAMS_LEN => {
            let word = |i: usize| u32::from_be_bytes(bytes[i..i + 4].try_into().unwrap());
            Ok(Some(Cost {
                m_kib: word(9),
                t: word(13),
                p: word(17),
            }))
        }
        _ => Err(Error::KeyFile("unknown key file mode")),
    }
}

pub fn open_identity(
    alg: &Algorithms,
    bytes: &[u8],
    passphrase: Option<&str>,
) -> Result<Identity, Error> {
    match inspect(bytes)? {
        None => Identity::from_bytes(alg, &bytes[9..]),
        Some(cost) => {
            if !cost.within_caps() {
                return Err(Error::KeyFile(
                    "key file asks for Argon2id parameters beyond the caps",
                ));
            }
            let passphrase = passphrase.ok_or(Error::Passphrase)?;
            let (header, sealed) = bytes.split_at(PARAMS_LEN);
            let key = stretch(passphrase, &header[21..53], cost)?;
            let secret = Zeroizing::new(
                Cascade::new(&key)
                    .open(0, sealed, header)
                    .ok_or(Error::Passphrase)?,
            );
            Identity::from_bytes(alg, &secret)
        }
    }
}
