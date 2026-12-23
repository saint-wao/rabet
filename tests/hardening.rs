//! Tests for guards that nothing else would notice were missing. Each one
//! covers a change that `cargo-mutants` made without any test failing.

use rabet::keyfile::{self, portable_passphrase, Cost};
use rabet::{Algorithms, Error, Identity};

#[test]
fn random_fills_the_whole_buffer() {
    let mut a = [0u8; 64];
    let mut b = [0u8; 64];
    rabet::random(&mut a).unwrap();
    rabet::random(&mut b).unwrap();
    assert_ne!(a, b);
    for half in [&a[..32], &a[32..], &b[..32], &b[32..]] {
        assert_ne!(half, [0u8; 32]);
    }
}

/// A protected key file that asks for this cost. The contents are junk.
fn asking_for(m_kib: u32, t: u32, p: u32) -> Vec<u8> {
    let mut f = b"RABET3KF\x01".to_vec();
    for word in [m_kib, t, p] {
        f.extend_from_slice(&word.to_be_bytes());
    }
    f.resize(9 + 12 + 32 + 77156 + 32, 0);
    f
}

#[test]
fn argon2_cost_caps_are_enforced_on_reading() {
    let alg = Algorithms::load().unwrap();
    let max = 8 * 1024 * 1024;
    for (m, t, p) in [
        (max + 1, 1, 1),
        (u32::MAX, 1, 1),
        (1024, 65, 1),
        (1024, 0, 1),
        (1024, 1, 65),
        (1024, 1, 0),
        (8 * 4 - 1, 1, 4),
    ] {
        match keyfile::open_identity(&alg, &asking_for(m, t, p), Some("x")) {
            Err(Error::KeyFile(why)) => assert!(why.contains("beyond the caps"), "{why}"),
            other => panic!("({m}, {t}, {p}) gave {:?}", other.err()),
        }
    }
    // Exactly on the lower limits: accepted, so only the passphrase is wrong.
    for (m, t, p) in [(8, 1, 1), (8 * 64, 1, 64), (8, 64, 1)] {
        let r = keyfile::open_identity(&alg, &asking_for(m, t, p), Some("x"));
        assert!(matches!(r, Err(Error::Passphrase)), "({m}, {t}, {p})");
    }
}

#[test]
fn argon2_cost_floor_is_exact() {
    let floor = |m_kib, t| Cost { m_kib, t, p: 4 }.meets_floor();
    let (gib2, mib64) = (2 * 1024 * 1024, 64 * 1024);
    assert!(floor(gib2, 1) && floor(mib64, 3) && floor(gib2 - 1, 3));
    assert!(!floor(gib2, 0) && !floor(gib2 - 1, 1) && !floor(gib2 - 1, 2));
    assert!(!floor(mib64, 2) && !floor(mib64 - 1, 3) && !floor(mib64 - 1, 64));
    assert!(Cost::STRONG.meets_floor() && Cost::MODERATE.meets_floor());
    let id = Identity::generate(&Algorithms::load().unwrap()).unwrap();
    let weak = Cost {
        m_kib: mib64 - 1,
        t: 3,
        p: 4,
    };
    assert!(keyfile::seal_identity(&id, Some(("pass", weak))).is_err());
}

/// The short slices here are cut from valid full-length buffers, so a missing
/// check would make C read the rest and succeed, and the test would fail.
#[test]
fn wrong_lengths_never_reach_c() {
    let alg = Algorithms::load().unwrap();
    for kem in [&alg.mlkem, &alg.frodo] {
        let (pk, sk) = kem.keypair().unwrap();
        let (ct, ss) = kem.encapsulate(&pk).unwrap();
        assert!(kem.decapsulate(&ct, &sk).unwrap() == ss);
        assert!(kem.encapsulate(&pk[..pk.len() - 1]).is_err());
        assert!(kem.decapsulate(&ct[..ct.len() - 1], &sk).is_err());
        assert!(kem.decapsulate(&ct, &sk[..sk.len() - 1]).is_err());
    }
    for sig in [&alg.mldsa, &alg.slhdsa] {
        let (pk, sk) = sig.keypair().unwrap();
        let s = sig.sign(b"m", &sk).unwrap();
        assert!(sig.verify(b"m", &s, &pk));
        assert!(sig.sign(b"m", &sk[..sk.len() - 1]).is_err());
        assert!(!sig.verify(b"m", &s[..s.len() - 1], &pk));
        assert!(!sig.verify(b"m", &s, &pk[..pk.len() - 1]));
    }
}

#[test]
fn only_long_assigned_characters_are_allowed_in_new_passphrases() {
    for ok in [
        "",
        "correct horse",
        "caf\u{e9}",
        "cafe\u{301}",
        "nywila \u{20ac}",
        "\u{d55c}\u{ae00}",
        "\u{e000}",
    ] {
        assert!(portable_passphrase(ok), "{ok:?}");
    }
    // Assigned after 13.0 (U+0897 in 16.0, U+061D in 14.0), never assigned
    // (U+0378), a noncharacter, range edges, and above U+FFFF.
    for bad in [
        "a\u{897}",
        "\u{61d}",
        "\u{378}",
        "\u{379}",
        "\u{ffff}",
        "\u{1f511}",
    ] {
        assert!(!portable_passphrase(bad), "{bad:?}");
    }
    assert!(portable_passphrase("\u{377}\u{37a}"));
}

/// After `open`, the dead stack below it must have been cleared. Runs `open`
/// on a thread whose stack is memory this test owns, filled with a pattern,
/// and looks for the cleared area once the thread has ended.
#[test]
fn the_stack_is_scrubbed_after_opening() {
    use std::ffi::c_void;
    extern "C" fn body(_: *mut c_void) -> *mut c_void {
        let read = |n: &str| std::fs::read(format!("vectors/{n}")).unwrap();
        let alg = Algorithms::load().unwrap();
        let bob = keyfile::open_identity(&alg, &read("bob.rkey"), None).unwrap();
        let alice = [rabet::Bundle::from_bytes(&read("alice.rpub")).unwrap()];
        let file = std::io::Cursor::new(read("valid-70000.rabet"));
        let mut out = Vec::new();
        let policy = rabet::Policy::permissive(1_800_000_000);
        rabet::open(&alg, file, &mut out, &bob, &alice, &policy).unwrap();
        std::ptr::null_mut()
    }
    const SIZE: usize = 4 << 20;
    let mut stack = vec![0xA5u8; SIZE + 4096];
    let skip = stack.as_ptr().align_offset(4096);
    // SAFETY: the stack is aligned, large enough, and outlives the thread,
    // which is joined before the memory is looked at.
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        assert_eq!(libc::pthread_attr_init(&mut attr), 0);
        let base = stack.as_mut_ptr().add(skip).cast();
        assert_eq!(libc::pthread_attr_setstack(&mut attr, base, SIZE), 0);
        let mut thread: libc::pthread_t = std::mem::zeroed();
        let rc = libc::pthread_create(&mut thread, &attr, body, std::ptr::null_mut());
        assert_eq!(rc, 0);
        assert_eq!(libc::pthread_join(thread, std::ptr::null_mut()), 0);
        libc::pthread_attr_destroy(&mut attr);
    }
    let longest = stack.split(|&b| b != 0).map(<[u8]>::len).max().unwrap_or(0);
    assert!(
        longest >= 120 * 1024,
        "longest cleared area is {longest} bytes"
    );
}
