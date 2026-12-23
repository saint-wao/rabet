//! Hashing and key derivation (SPEC §4.1, §4.2, §4.5). Everything here is glue
//! around the RustCrypto `sha2`, `sha3`, `hmac` and `hkdf` crates.

use hkdf::{Hkdf, SimpleHkdf};
use hmac::{Hmac, KeyInit, Mac, SimpleHmac};
use sha2::{Digest, Sha512};
use sha3::Sha3_512;
use zeroize::Zeroizing;

/// Length of a dual digest: SHA3-512 output followed by SHA-512 output.
pub const DD_LEN: usize = 128;

fn lp(data: &[u8]) -> [u8; 4] {
    u32::try_from(data.len())
        .expect("length-prefixed field over 4 GiB")
        .to_be_bytes()
}

/// Incremental dual digest `DD(label, data)`.
#[derive(Clone)]
pub struct DualDigest {
    sha3: Sha3_512,
    sha2: Sha512,
}

impl DualDigest {
    pub fn new(label: &[u8]) -> Self {
        let mut d = Self {
            sha3: Sha3_512::new(),
            sha2: Sha512::new(),
        };
        d.update(&lp(label));
        d.update(label);
        d
    }

    pub fn update(&mut self, data: &[u8]) {
        self.sha3.update(data);
        self.sha2.update(data);
    }

    pub fn finish(self) -> [u8; DD_LEN] {
        let mut out = [0u8; DD_LEN];
        out[..64].copy_from_slice(&self.sha3.finalize());
        out[64..].copy_from_slice(&self.sha2.finalize());
        out
    }
}

/// `DD(label, part_0 || part_1 || ...)`.
pub fn dd(label: &[u8], parts: &[&[u8]]) -> [u8; DD_LEN] {
    let mut d = DualDigest::new(label);
    for part in parts {
        d.update(part);
    }
    d.finish()
}

/// Dual KDF `DK(ikm, info, L, label)`: HKDF-SHA3-512 XOR HKDF-SHA-512 with an
/// all-zero 64-byte salt.
pub fn dk(ikm: &[u8], info: &[u8], len: usize, label: &[u8]) -> Zeroizing<Vec<u8>> {
    assert!(len > 0 && len <= 255 * 64, "DK output length out of range");
    let len16 = u16::try_from(len).expect("checked above");
    let mut full_info = Vec::with_capacity(10 + label.len() + info.len());
    full_info.extend_from_slice(&lp(label));
    full_info.extend_from_slice(label);
    full_info.extend_from_slice(&lp(info));
    full_info.extend_from_slice(info);
    full_info.extend_from_slice(&len16.to_be_bytes());

    let salt = [0u8; 64];
    let mut a = Zeroizing::new(vec![0u8; len]);
    let mut b = Zeroizing::new(vec![0u8; len]);
    SimpleHkdf::<Sha3_512>::new(Some(&salt), ikm)
        .expand(&full_info, &mut a)
        .expect("length checked");
    Hkdf::<Sha512>::new(Some(&salt), ikm)
        .expand(&full_info, &mut b)
        .expect("length checked");
    for (x, y) in a.iter_mut().zip(b.iter()) {
        *x ^= *y;
    }
    a
}

/// Dual MAC `DM(key, data)`: HMAC-SHA3-512 followed by HMAC-SHA-512. The two
/// are joined, not XORed, so a collision needs a collision in both hashes.
/// The key must be used for nothing else: each half depends on it alone.
pub fn dm(key: &[u8; 64], data: &[u8]) -> [u8; DD_LEN] {
    let mut a = SimpleHmac::<Sha3_512>::new_from_slice(key).expect("any length is valid");
    let mut b = Hmac::<Sha512>::new_from_slice(key).expect("any length is valid");
    a.update(data);
    b.update(data);
    let mut out = [0u8; DD_LEN];
    out[..64].copy_from_slice(&a.finalize().into_bytes());
    out[64..].copy_from_slice(&b.finalize().into_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dm_depends_on_every_input_in_both_halves() {
        let base = dm(&[7; 64], b"data");
        let mut key = [7; 64];
        key[63] ^= 1;
        for other in [dm(&key, b"data"), dm(&[7; 64], b"datb")] {
            assert_ne!(base[..64], other[..64]);
            assert_ne!(base[64..], other[64..]);
        }
        assert_ne!(base[..64], base[64..]);
    }

    #[test]
    fn dd_is_both_hashes_over_the_prefixed_input() {
        let mut input = vec![0, 0, 0, 3];
        input.extend_from_slice(b"abc");
        input.extend_from_slice(b"hello");
        let out = dd(b"abc", &[b"hel", b"lo"]);
        assert_eq!(&out[..64], Sha3_512::digest(&input).as_slice());
        assert_eq!(&out[64..], Sha512::digest(&input).as_slice());
    }

    #[test]
    fn dk_separates_labels_info_and_lengths() {
        let a = dk(b"k", b"i", 64, b"x");
        assert_ne!(*a, *dk(b"k", b"i", 64, b"y"));
        assert_ne!(*a, *dk(b"k", b"j", 64, b"x"));
        // A shorter output is not a prefix of a longer one, because L is bound.
        assert_ne!(a[..32], dk(b"k", b"i", 32, b"x")[..]);
    }
}
