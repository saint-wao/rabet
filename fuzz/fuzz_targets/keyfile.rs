//! Passphrase-protected key files, which `parse` skips. Uses a cheap (but
//! within-caps) Argon2id cost so that the whole path runs quickly.
//!
//! Input: op || offset (4) || value || passphrase bytes.
#![no_main]
use std::path::PathBuf;
use std::sync::OnceLock;

use argon2::{Algorithm, Argon2, Params, Version};
use libfuzzer_sys::fuzz_target;
use rabet::aead::Cascade;
use rabet::kdf::dk;
use rabet::{keyfile, Algorithms, Error, Identity};
use unicode_normalization::UnicodeNormalization;

/// Largest Argon2id cost to run; anything above is only parsed.
const MAX_KIB: u32 = 1024;

struct Fixture { alg: Algorithms, alice: Identity }

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vectors/alice.rkey");
        let alg = Algorithms::load().unwrap();
        let alice = keyfile::open_identity(&alg, &std::fs::read(path).unwrap(), None).unwrap();
        Fixture { alg, alice }
    })
}

/// SPEC §5.4 written out here, because `seal_identity` refuses cheap costs.
fn protect(secret: &[u8], passphrase: &str) -> Vec<u8> {
    let mut out = b"RABET3KF\x01".to_vec();
    for word in [8u32, 1, 1] { out.extend_from_slice(&word.to_be_bytes()) }
    out.extend_from_slice(&[0x5a; 32]);
    let mut s = [0u8; 64];
    let password: String = passphrase.nfc().collect();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(8, 1, 1, Some(64)).unwrap())
        .hash_password_into(password.as_bytes(), &out[21..53], &mut s).unwrap();
    let sealed = Cascade::new(&dk(&s, b"", 64, b"rabet3/keyfile")).seal(0, secret, &out);
    out.extend(sealed);
    out
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 6 { return }
    let f = fixture();
    let Ok(pass) = std::str::from_utf8(&data[6..]) else { return };
    let good = protect(f.alice.as_bytes(), pass);
    let mut file = good.clone();
    let at = u32::from_le_bytes(data[1..5].try_into().unwrap()) as usize % file.len();
    match data[0] % 5 {
        0 => {}
        1 => file[at] = data[5],
        2 => file[at % 53] = data[5], // concentrate on magic, mode, cost, salt
        3 => file.truncate(at),
        _ => file.insert(at, data[5]),
    }
    if let Ok(Some(c)) = keyfile::inspect(&file) {
        let runs = (1..=64).contains(&c.p) && (1..=64).contains(&c.t) && c.m_kib >= 8 * c.p
            && c.m_kib <= 8 * 1024 * 1024;
        if runs && (c.m_kib > MAX_KIB || c.t > 4) { return }
    }
    let r = keyfile::open_identity(&f.alg, &file, Some(pass));
    if file == good {
        assert!(r.expect("good key file refused").as_bytes() == f.alice.as_bytes());
        // Canonically equivalent spellings are the same passphrase.
        let nfd: String = pass.nfd().collect();
        assert!(keyfile::open_identity(&f.alg, &good, Some(&nfd)).is_ok());
        let wrong = format!("{pass}x");
        if wrong.nfc().ne(pass.nfc()) {
            assert!(matches!(keyfile::open_identity(&f.alg, &good, Some(&wrong)), Err(Error::Passphrase)));
        }
    } else {
        assert!(r.is_err(), "a damaged protected key file loaded");
    }
});
