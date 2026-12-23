//! End-to-end tests of the sealed-file format.

use std::io::{Cursor, Read, Seek, SeekFrom};
use std::sync::OnceLock;

use rabet::format::{sealed_length, CHUNK, COMMIT_LEN, HEADER_LEN, MAX_SKEW, TRAILER_LEN};
use rabet::keyfile::{self, Cost};
use rabet::{open, seal, Algorithms, Bundle, Error, Identity, Policy};

const NOW: u64 = 1_800_000_000;

struct World {
    alg: Algorithms,
    alice: Identity,
    bob: Identity,
    carol: Identity,
}

fn world() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        let alg = Algorithms::load().expect("liboqs 0.17 with the Rabet algorithms");
        let alice = Identity::generate(&alg).unwrap();
        let bob = Identity::generate(&alg).unwrap();
        let carol = Identity::generate(&alg).unwrap();
        World {
            alg,
            alice,
            bob,
            carol,
        }
    })
}

fn fresh() -> Policy<'static> {
    Policy {
        now: NOW,
        max_age: None,
        seen: None,
        max_size: None,
    }
}

/// Alice seals `msg` to Bob.
fn seal_to_bob(msg: &[u8], ts: u64) -> Vec<u8> {
    let w = world();
    let mut out = Vec::new();
    let info = seal(
        &w.alg,
        msg,
        msg.len() as u64,
        &mut out,
        w.bob.bundle(),
        &w.alice,
        ts,
    )
    .unwrap();
    assert_eq!(info.file_length, out.len() as u64);
    assert_eq!(Some(out.len() as u64), sealed_length(msg.len() as u64));
    out
}

fn bob_opens(
    file: &[u8],
    senders: &[Bundle],
    f: &Policy<'_>,
) -> Result<(Vec<u8>, rabet::Opened), Error> {
    let w = world();
    let mut out = Vec::new();
    let opened = open(&w.alg, Cursor::new(file), &mut out, &w.bob, senders, f)?;
    Ok((out, opened))
}

fn from_alice() -> Vec<Bundle> {
    vec![world().alice.bundle().clone()]
}

#[test]
fn round_trips_across_padding_and_chunk_boundaries() {
    let sizes = [
        0usize, 1, 100, 4088, 4089, 65528, 65529, 65536, 131_064, 131_065, 300_001,
    ];
    for &n in &sizes {
        let msg: Vec<u8> = (0..n).map(|i| (i * 31 + 7) as u8).collect();
        let file = seal_to_bob(&msg, NOW);
        let (plain, opened) = bob_opens(&file, &from_alice(), &fresh()).unwrap();
        assert_eq!(plain, msg, "size {n}");
        assert_eq!(opened.length, n as u64);
        assert_eq!(opened.timestamp, NOW);
        assert_eq!(opened.sender, 0);
    }
}

#[test]
fn small_messages_are_indistinguishable_by_size() {
    let a = seal_to_bob(b"", NOW);
    let b = seal_to_bob(&[0u8; 4088], NOW);
    assert_eq!(a.len(), b.len());
}

#[test]
fn neither_identity_appears_in_the_file() {
    let w = world();
    let file = seal_to_bob(b"hello", NOW);
    for bundle in [w.alice.bundle(), w.bob.bundle()] {
        let fp = bundle.fingerprint();
        for needle in [
            &fp[..16],
            &bundle.mldsa()[..32],
            &bundle.slhdsa()[..32],
            bundle.x448(),
        ] {
            assert!(!file.windows(needle.len()).any(|win| win == needle));
        }
    }
}

#[test]
fn picks_the_right_sender_among_candidates() {
    let w = world();
    let file = seal_to_bob(b"who sent this?", NOW);
    let candidates = vec![
        w.carol.bundle().clone(),
        w.bob.bundle().clone(),
        w.alice.bundle().clone(),
    ];
    let (_, opened) = bob_opens(&file, &candidates, &fresh()).unwrap();
    assert_eq!(opened.sender, 2);
}

#[test]
fn wrong_recipient_or_wrong_sender_gives_the_uniform_error() {
    let w = world();
    let file = seal_to_bob(b"x", NOW);
    // Carol is not the recipient.
    let r = open(
        &w.alg,
        Cursor::new(&file),
        &mut Vec::new(),
        &w.carol,
        &from_alice(),
        &fresh(),
    );
    assert!(matches!(r, Err(Error::Open)));
    // Bob expects Carol, but Alice sent it.
    let r = bob_opens(&file, &[w.carol.bundle().clone()], &fresh());
    assert!(matches!(r, Err(Error::Open)));
    // No candidates at all.
    assert!(matches!(bob_opens(&file, &[], &fresh()), Err(Error::Open)));
}

#[test]
fn every_region_is_authenticated() {
    let file = seal_to_bob(&vec![5u8; 70_000], NOW);
    let len = file.len();
    let body = HEADER_LEN + COMMIT_LEN;
    // (offset, what must happen)
    type Check = fn(&Error) -> bool;
    let cases: Vec<(usize, Check)> = vec![
        (0, |e| matches!(e, Error::Format(_))),              // magic
        (9, |e| matches!(e, Error::Format(_))),              // suite
        (10, |e| matches!(e, Error::Open)),                  // ML-KEM ciphertext
        (10 + 1568 + 5000, |e| matches!(e, Error::Open)),    // FrodoKEM ciphertext
        (HEADER_LEN - 9, |e| matches!(e, Error::Open)),      // X448 share
        (HEADER_LEN - 1, |e| matches!(e, Error::Format(_))), // padded length
        (HEADER_LEN, |e| matches!(e, Error::Open)),          // commitment
        (body, |e| matches!(e, Error::Open)),                // first chunk
        (body + CHUNK as usize + 40, |e| matches!(e, Error::Open)), // second chunk
        (len - TRAILER_LEN, |e| matches!(e, Error::Open)),   // trailer
        (len - 1, |e| matches!(e, Error::Open)),             // trailer tag
    ];
    for (offset, expected) in cases {
        let mut bad = file.clone();
        bad[offset] ^= 0x01;
        match bob_opens(&bad, &from_alice(), &fresh()) {
            Err(e) => assert!(expected(&e), "offset {offset}: unexpected {e:?}"),
            Ok(_) => panic!("offset {offset}: tampered file opened"),
        }
    }
}

#[test]
fn x448_share_set_to_a_low_order_point_fails_uniformly() {
    let mut file = seal_to_bob(b"x", NOW);
    let x = HEADER_LEN - 8 - 56;
    for point in [[0u8; 56], {
        let mut p = [0u8; 56];
        p[0] = 1;
        p
    }] {
        file[x..x + 56].copy_from_slice(&point);
        assert!(matches!(
            bob_opens(&file, &from_alice(), &fresh()),
            Err(Error::Open)
        ));
    }
}

#[test]
fn length_changes_are_rejected_before_any_cryptography() {
    let file = seal_to_bob(b"abc", NOW);
    let mut longer = file.clone();
    longer.push(0);
    let shorter = &file[..file.len() - 1];
    for f in [&longer[..], shorter, &file[..100], &[][..]] {
        assert!(matches!(
            bob_opens(f, &from_alice(), &fresh()),
            Err(Error::Format(_))
        ));
    }
}

#[test]
fn non_canonical_padded_length_is_rejected() {
    let mut file = seal_to_bob(b"abc", NOW);
    // 4097 is not a Padmé value.
    file[HEADER_LEN - 8..HEADER_LEN].copy_from_slice(&4097u64.to_be_bytes());
    assert!(matches!(
        bob_opens(&file, &from_alice(), &fresh()),
        Err(Error::Format(_))
    ));
    file[HEADER_LEN - 8..HEADER_LEN].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(matches!(
        bob_opens(&file, &from_alice(), &fresh()),
        Err(Error::Format(_))
    ));
}

#[test]
fn size_limit_is_applied_before_any_cryptography() {
    let file = seal_to_bob(&vec![0u8; 100_000], NOW);
    let mut limit = Policy::permissive(NOW);
    limit.max_size = Some(file.len() as u64 - 1);
    assert!(matches!(
        bob_opens(&file, &from_alice(), &limit),
        Err(Error::Format(_))
    ));
    limit.max_size = Some(file.len() as u64);
    assert!(bob_opens(&file, &from_alice(), &limit).is_ok());
}

#[test]
fn signatures_do_not_transplant_between_files() {
    let a = seal_to_bob(b"first", NOW);
    let b = seal_to_bob(b"other", NOW);
    let mut mix = a.clone();
    let t = mix.len() - TRAILER_LEN;
    mix[t..].copy_from_slice(&b[t..]);
    assert!(bob_opens(&mix, &from_alice(), &fresh()).is_err());
}

#[test]
fn freshness_rules() {
    let file = seal_to_bob(b"t", NOW);
    let future = seal_to_bob(b"t", NOW + MAX_SKEW + 1);
    assert!(matches!(
        bob_opens(&future, &from_alice(), &fresh()),
        Err(Error::Replay(_))
    ));
    let near_future = seal_to_bob(b"t", NOW + MAX_SKEW);
    assert!(bob_opens(&near_future, &from_alice(), &fresh()).is_ok());

    let later = Policy {
        now: NOW + 3600,
        max_age: Some(3599),
        seen: None,
        max_size: None,
    };
    assert!(matches!(
        bob_opens(&file, &from_alice(), &later),
        Err(Error::Replay(_))
    ));
    let later = Policy {
        now: NOW + 3600,
        max_age: Some(3600),
        seen: None,
        max_size: None,
    };
    assert!(bob_opens(&file, &from_alice(), &later).is_ok());

    let (_, first) = bob_opens(&file, &from_alice(), &fresh()).unwrap();
    let id = first.id;
    let seen = move |x: &[u8; 32]| *x == id;
    let f = Policy {
        now: NOW,
        max_age: None,
        seen: Some(&seen),
        max_size: None,
    };
    assert!(matches!(
        bob_opens(&file, &from_alice(), &f),
        Err(Error::Replay(_))
    ));
}

#[test]
fn nothing_is_written_before_the_signatures_verify() {
    let w = world();
    let mut file = seal_to_bob(b"secret contents", NOW);
    let body = HEADER_LEN + COMMIT_LEN;
    file[body + 3] ^= 1;
    let mut out = Vec::new();
    let r = open(
        &w.alg,
        Cursor::new(&file),
        &mut out,
        &w.bob,
        &from_alice(),
        &fresh(),
    );
    assert!(r.is_err());
    assert!(out.is_empty());
}

#[test]
fn sealing_refuses_input_of_the_wrong_length() {
    let w = world();
    let r = seal(
        &w.alg,
        &b"four"[..],
        5,
        &mut Vec::new(),
        w.bob.bundle(),
        &w.alice,
        NOW,
    );
    assert!(matches!(r, Err(Error::InputChanged)));
    let r = seal(
        &w.alg,
        &b"four"[..],
        3,
        &mut Vec::new(),
        w.bob.bundle(),
        &w.alice,
        NOW,
    );
    assert!(matches!(r, Err(Error::InputChanged)));
}

/// A reader that changes one byte after the first complete pass.
struct Shifty {
    inner: Cursor<Vec<u8>>,
    passes: u32,
    target: usize,
}

impl Read for Shifty {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Seek for Shifty {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        if pos == SeekFrom::Start((HEADER_LEN + COMMIT_LEN) as u64) {
            self.passes += 1;
            if self.passes == 2 {
                self.inner.get_mut()[self.target] ^= 1;
            }
        }
        self.inner.seek(pos)
    }
}

#[test]
fn a_file_changed_between_passes_is_rejected() {
    let w = world();
    let file = seal_to_bob(&vec![1u8; 100_000], NOW);
    let target = HEADER_LEN + COMMIT_LEN + CHUNK as usize + 100;
    let reader = Shifty {
        inner: Cursor::new(file),
        passes: 0,
        target,
    };
    let r = open(
        &w.alg,
        reader,
        &mut Vec::new(),
        &w.bob,
        &from_alice(),
        &fresh(),
    );
    assert!(
        matches!(r, Err(Error::Corrupt(_)) | Err(Error::InputChanged)),
        "{r:?}"
    );
}

#[test]
fn bundles_are_validated() {
    let w = world();
    let good = w.alice.bundle().as_bytes().to_vec();
    assert!(Bundle::from_bytes(&good).is_ok());
    assert!(Bundle::from_bytes(&good[1..]).is_err());
    let mut bad = good.clone();
    bad[0] ^= 1;
    assert!(Bundle::from_bytes(&bad).is_err());
    let mut bad = good.clone();
    bad[9] = 2;
    assert!(Bundle::from_bytes(&bad).is_err());
}

#[test]
fn key_files_round_trip_and_resist_tampering() {
    let w = world();
    // Unprotected.
    let plain = keyfile::seal_identity(&w.alice, None).unwrap();
    let back = keyfile::open_identity(&w.alg, &plain, None).unwrap();
    assert_eq!(back.bundle(), w.alice.bundle());

    // Protected with the moderate RFC 9106 profile.
    let sealed = keyfile::seal_identity(&w.alice, Some(("correct horse", Cost::MODERATE))).unwrap();
    assert!(!sealed.windows(64).any(|x| x == &w.alice.as_bytes()[10..74]));
    let back = keyfile::open_identity(&w.alg, &sealed, Some("correct horse")).unwrap();
    assert_eq!(back.bundle(), w.alice.bundle());
    assert!(matches!(
        keyfile::open_identity(&w.alg, &sealed, Some("wrong")),
        Err(Error::Passphrase)
    ));
    assert!(matches!(
        keyfile::open_identity(&w.alg, &sealed, None),
        Err(Error::Passphrase)
    ));

    // Unicode normalisation: NFC and NFD spellings are the same passphrase.
    let nfc = keyfile::seal_identity(&w.alice, Some(("caf\u{e9}", Cost::MODERATE))).unwrap();
    assert!(keyfile::open_identity(&w.alg, &nfc, Some("cafe\u{301}")).is_ok());

    // Lowering the stored cost is caught by the AEAD's associated data.
    let mut weaker = sealed.clone();
    weaker[16] = 2; // t: 3 -> 2
    assert!(keyfile::open_identity(&w.alg, &weaker, Some("correct horse")).is_err());

    // Absurd costs are refused before Argon2 runs.
    let mut greedy = sealed.clone();
    greedy[9..13].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(matches!(
        keyfile::open_identity(&w.alg, &greedy, Some("x")),
        Err(Error::KeyFile(_))
    ));

    // Passphrases outside the BMP are refused when writing (SPEC §5.4).
    assert!(
        keyfile::seal_identity(&w.alice, Some(("todhri-\u{105D2}\u{307}", Cost::MODERATE)))
            .is_err()
    );
    assert!(keyfile::seal_identity(&w.alice, Some(("key \u{1F511}", Cost::MODERATE))).is_err());

    // Weak costs are refused when writing.
    let weak = Cost {
        m_kib: 65536,
        t: 2,
        p: 4,
    };
    assert!(keyfile::seal_identity(&w.alice, Some(("x", weak))).is_err());
}

#[test]
fn identity_secret_must_match_its_bundle() {
    let w = world();
    let mut mixed = w.alice.as_bytes().to_vec();
    let bundle_at = mixed.len() - rabet::identity::BUNDLE_LEN;
    mixed[bundle_at..].copy_from_slice(w.bob.bundle().as_bytes());
    assert!(matches!(
        Identity::from_bytes(&w.alg, &mixed),
        Err(Error::KeyFile(_))
    ));
    assert!(Identity::from_bytes(&w.alg, w.alice.as_bytes()).is_ok());
}
