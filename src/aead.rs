//! The cascade AEAD (SPEC §4.3): AES-256-GCM inside ChaCha20-Poly1305, with
//! independent keys and a shared counter nonce.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaNonce};

pub const KEY_LEN: usize = 64;
/// Two 16-byte tags.
pub const OVERHEAD: usize = 32;

pub struct Cascade {
    inner: Aes256Gcm,
    outer: ChaCha20Poly1305,
}

fn nonce(index: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&index.to_be_bytes());
    n
}

impl Cascade {
    /// `key` must be exactly 64 bytes of fresh, per-purpose key material.
    pub fn new(key: &[u8]) -> Self {
        assert_eq!(key.len(), KEY_LEN, "cascade key must be 64 bytes");
        Self {
            inner: Aes256Gcm::new_from_slice(&key[..32]).expect("32-byte key"),
            outer: ChaCha20Poly1305::new_from_slice(&key[32..]).expect("32-byte key"),
        }
    }

    pub fn seal(&self, index: u64, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let n = nonce(index);
        let middle = self
            .inner
            .encrypt(
                &AesNonce::from(n),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("AES-GCM input within limits");
        self.outer
            .encrypt(&ChaNonce::from(n), Payload { msg: &middle, aad })
            .expect("ChaCha20-Poly1305 input within limits")
    }

    /// Returns `None` on any authentication failure, without saying which
    /// layer rejected the input.
    pub fn open(&self, index: u64, ciphertext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let n = nonce(index);
        let middle = self
            .outer
            .decrypt(
                &ChaNonce::from(n),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .ok()?;
        self.inner
            .decrypt(&AesNonce::from(n), Payload { msg: &middle, aad })
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_rejections() {
        let key = [7u8; 64];
        let c = Cascade::new(&key);
        let ct = c.seal(5, b"message", b"aad");
        assert_eq!(ct.len(), 7 + OVERHEAD);
        assert_eq!(c.open(5, &ct, b"aad").unwrap(), b"message");
        assert!(c.open(6, &ct, b"aad").is_none());
        assert!(c.open(5, &ct, b"aaD").is_none());
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(c.open(5, &bad, b"aad").is_none());
        let mut other = key;
        other[0] ^= 1; // flips only the AES key
        assert!(Cascade::new(&other).open(5, &ct, b"aad").is_none());
    }
}
