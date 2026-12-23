//! Mutation testing on stable Rust: thousands of damaged inputs must each be
//! rejected cleanly — no panic, no output, no acceptance. The `fuzz/`
//! directory holds the same targets for cargo-fuzz (nightly).

use std::io::Cursor;

use rabet::format::{file_length, HEADER_LEN};
use rabet::pad::padme;
use rabet::{keyfile, open, seal, Algorithms, Bundle, Identity, Policy};

/// SplitMix64: a reproducible test-only generator.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn iterations() -> usize {
    std::env::var("RABET_MUTATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1500)
}

#[test]
fn mutated_files_never_open_and_never_panic() {
    let alg = Algorithms::load().unwrap();
    let alice = Identity::generate(&alg).unwrap();
    let bob = Identity::generate(&alg).unwrap();
    let msg = vec![0x42u8; 70_000];
    let mut file = Vec::new();
    seal(
        &alg,
        &msg[..],
        msg.len() as u64,
        &mut file,
        bob.bundle(),
        &alice,
        1000,
    )
    .unwrap();
    let senders = [alice.bundle().clone()];
    let fresh = Policy {
        now: 1000,
        max_age: None,
        seen: None,
        max_size: None,
    };

    let mut rng = Rng(0x5241_4245_5433);
    let n = iterations();
    for round in 0..n {
        let mut f = file.clone();
        let kind = rng.below(7);
        match kind {
            0 => {
                let i = rng.below(f.len());
                f[i] ^= 1 << rng.below(8);
            }
            1 => {
                let i = rng.below(f.len());
                f[i] = rng.next() as u8;
            }
            2 => {
                let len = rng.below(f.len());
                f.truncate(len);
            }
            3 => {
                for _ in 0..=rng.below(64) {
                    f.push(rng.next() as u8);
                }
            }
            4 => {
                // A different, internally consistent padded length.
                let p = padme(4096 + rng.below(1 << 20) as u64).max(4096);
                f[HEADER_LEN - 8..HEADER_LEN].copy_from_slice(&p.to_be_bytes());
                f.resize(file_length(p).unwrap() as usize, 0);
            }
            5 => {
                let i = rng.below(HEADER_LEN);
                f[i] ^= 0xff;
            } // header only
            _ => {
                let a = rng.below(f.len());
                let b = rng.below(f.len());
                f.swap(a, b);
            }
        }
        if f == file {
            continue;
        }
        let mut out = Vec::new();
        let result = open(&alg, Cursor::new(&f), &mut out, &bob, &senders, &fresh);
        assert!(
            result.is_err(),
            "round {round} (kind {kind}) opened a mutated file"
        );
        assert!(
            out.is_empty(),
            "round {round} (kind {kind}) wrote output for a rejected file"
        );
    }
}

#[test]
fn random_bundles_and_key_files_are_rejected_without_panicking() {
    let alg = Algorithms::load().unwrap();
    let id = Identity::generate(&alg).unwrap();
    let good_bundle = id.bundle().as_bytes().to_vec();
    let good_key = keyfile::seal_identity(&id, None).unwrap();
    let mut rng = Rng(7);
    for _ in 0..iterations() {
        let mut b = good_bundle.clone();
        match rng.below(3) {
            0 => {
                let i = rng.below(10);
                b[i] ^= 1 << rng.below(8);
            }
            1 => b.truncate(rng.below(b.len())),
            _ => b.push(0),
        }
        assert!(Bundle::from_bytes(&b).is_err());

        let mut k = good_key.clone();
        match rng.below(4) {
            0 => k.truncate(rng.below(k.len())),
            1 => k.push(rng.next() as u8),
            2 => {
                k[8] = 2 + rng.below(250) as u8;
            }
            _ => {
                let i = 9 + rng.below(k.len() - 9);
                k[i] ^= 1 << rng.below(8);
            }
        }
        // Flipping a bit inside a secret key may leave it loadable (the
        // check is a consistency test, not a MAC); it must never panic and
        // must never yield a different public identity.
        if let Ok(loaded) = keyfile::open_identity(&alg, &k, None) {
            assert_eq!(loaded.bundle().as_bytes(), &good_bundle[..]);
        }
    }
}

/// Other people's public keys are untrusted input too: encrypting to a
/// hostile recipient bundle and checking signatures under a hostile sender
/// bundle must neither panic nor accept anything.
#[test]
fn hostile_public_keys_are_handled_cleanly() {
    let alg = Algorithms::load().unwrap();
    let id = Identity::generate(&alg).unwrap();
    let good = id.bundle().as_bytes().to_vec();
    let mut rng = Rng(0xB0B);
    for round in 0..iterations() {
        let mut b = good.clone();
        // Damage every component, from one bit to entirely random or constant.
        let kind = rng.below(4);
        for (start, len) in [
            (10, 1568),
            (1578, 21520),
            (23098, 56),
            (23154, 2592),
            (25746, 64),
        ] {
            let part = &mut b[start..start + len];
            match kind {
                0 => part[rng.below(len)] ^= 1 << rng.below(8),
                1 => part.iter_mut().for_each(|x| *x = rng.next() as u8),
                2 => part.fill(0xff),
                _ => part.fill(0),
            }
        }
        let Ok(bundle) = Bundle::from_bytes(&b) else {
            continue;
        };
        let kem = alg.mlkem.encapsulate(bundle.mlkem());
        if kind == 2 {
            // Coefficients of 0xfff are not reduced mod q (FIPS 203 §7.2).
            assert!(kem.is_err(), "round {round}: unreduced ML-KEM key accepted");
        }
        let _ = alg.frodo.encapsulate(bundle.frodo());
        let dh = rabet::identity::x448_encapsulate(bundle.x448());
        if kind == 3 {
            assert!(dh.is_err(), "round {round}: all-zero X448 key accepted");
        }
        let mut sig1 = vec![0u8; alg.mldsa.signature_len()];
        let mut sig2 = vec![0u8; alg.slhdsa.signature_len()];
        if round % 2 == 0 {
            sig1.iter_mut().for_each(|x| *x = rng.next() as u8);
            sig2.iter_mut().for_each(|x| *x = rng.next() as u8);
        }
        assert!(!alg.mldsa.verify(b"m", &sig1, bundle.mldsa()));
        assert!(!alg.slhdsa.verify(b"m", &sig2, bundle.slhdsa()));
    }
}
