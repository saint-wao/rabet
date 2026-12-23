//! A malicious but genuine sender: files whose signatures verify, with
//! arbitrary contents. This is the only way to reach the freshness rules and
//! the body decryption in `open` (SPEC §6.6 steps 5 and 6) with bad data.
//!
//! The result is compared with an independent statement of what SPEC.md
//! requires, so accepting too much, accepting too little and the wrong error
//! class are all failures. Slow (one SLH-DSA signature per input).
//!
//! Input: flags || size || ts delta (2) || length prefix (8) || pad at (4) ||
//!        pad byte || message bytes.
#![no_main]
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use rabet::aead::Cascade;
use rabet::format::{file_length, MAGIC, MAX_SKEW};
use rabet::identity::*;
use rabet::kdf::{dd, dk, dm};
use rabet::{keyfile, open, Algorithms, Error, Identity, Policy};

const NOW: u64 = 1_800_000_000;
const MAX_AGE: u64 = 1000;
const CHUNK: usize = 65536;
/// Canonical padded lengths: one chunk, exactly one, just over, exactly two.
const SIZES: [usize; 4] = [4096, 65536, 67584, 131072];

struct Prefix { header: Vec<u8>, t: [u8; 128], c: Vec<u8>, kb: Vec<u8>, kt: Vec<u8> }
struct Fixture { alg: Algorithms, alice: Identity, bob: Identity, files: Vec<Prefix> }

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vectors");
        let alg = Algorithms::load().unwrap();
        let load = |name: &str| {
            keyfile::open_identity(&alg, &std::fs::read(dir.join(name)).unwrap(), None).unwrap()
        };
        let (alice, bob) = (load("alice.rkey"), load("bob.rkey"));
        let files = SIZES.iter().map(|&p| {
            let (c1, s1) = alg.mlkem.encapsulate(bob.bundle().mlkem()).unwrap();
            let (c2, s2) = alg.frodo.encapsulate(bob.bundle().frodo()).unwrap();
            let (c3, s3) = x448_encapsulate(bob.bundle().x448()).unwrap();
            let header = [&MAGIC[..], &[0, 2], &c1, &c2, &c3, &(p as u64).to_be_bytes()].concat();
            let t = dd(b"rabet3/transcript",
                &[&header, &bob.bundle().fingerprint(), &alice.bundle().fingerprint()]);
            let mut ikm = Vec::new();
            for s in [&s1[..], &s2[..], &s3[..]] {
                ikm.extend_from_slice(&(s.len() as u32).to_be_bytes());
                ikm.extend_from_slice(s);
            }
            let m = dk(&ikm, &t, 64, b"rabet3/master");
            let key = |label: &[u8]| dk(&m, b"", 64, label).to_vec();
            Prefix { header, t, c: dm(key(b"rabet3/commitment")[..].try_into().unwrap(), &t).to_vec(), kb: key(b"rabet3/body"), kt: key(b"rabet3/trailer") }
        }).collect();
        Fixture { alg, alice, bob, files }
    })
}

fn secret_part(id: &Identity, skip: usize, len: usize) -> &[u8] { &id.as_bytes()[skip..skip + len] }

fuzz_target!(|data: &[u8]| {
    if data.len() < 17 { return }
    let f = fixture();
    let flags = data[0];
    let which = data[1] as usize % SIZES.len();
    let (p, k) = (SIZES[which], &f.files[which]);

    // The timestamp is centred on now, so both freshness limits are in reach.
    let ts = NOW.wrapping_add_signed(i64::from(i16::from_le_bytes([data[2], data[3]])) / 8);
    let raw_len = u64::from_be_bytes(data[4..12].try_into().unwrap());
    // Usually a length near the valid range; otherwise anything at all.
    let len = if flags & 1 == 0 { raw_len % (p as u64 + 16) } else { raw_len };
    let mut padded = vec![0u8; p];
    padded[..8].copy_from_slice(&len.to_be_bytes());
    let fits = len <= p as u64 - 8;
    if fits {
        for (d, s) in padded[8..8 + len as usize].iter_mut().zip(data[17..].iter().cycle()) { *d = *s }
    }
    let at = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize % p;
    if flags & 2 != 0 && at >= 8 { padded[at] ^= data[16] }

    // Chunks, optionally encrypted under the wrong index or last-flag.
    let n = p.div_ceil(CHUNK);
    let misbound = flags & 12 != 0;
    let body = Cascade::new(&k.kb);
    let mut chunks = Vec::new();
    for (i, piece) in padded.chunks(CHUNK).enumerate() {
        let index = i as u64 + u64::from(flags & 4 != 0);
        let last = (i + 1 == n) ^ (flags & 8 != 0);
        let aad = [&k.t[..], &k.c, &index.to_be_bytes(), &[u8::from(last)]].concat();
        chunks.extend(body.seal(index, piece, &aad));
    }

    let id = [data[1]; 32];
    let s = dd(b"rabet3/signed",
        &[&k.t, &k.c, &ts.to_be_bytes(), &id, &dd(b"rabet3/chunks", &[&chunks])]);
    let mldsa_at = 10 + MLKEM_SK + FRODO_SK + X448_LEN;
    let sig1 = f.alg.mldsa.sign(&s, secret_part(&f.alice, mldsa_at, MLDSA_SK)).unwrap();
    let sig2 = f.alg.slhdsa.sign(&s, secret_part(&f.alice, mldsa_at + MLDSA_SK, SLHDSA_SK)).unwrap();
    let plain = [&ts.to_be_bytes()[..], &id, &sig1, &sig2].concat();
    let trailer = Cascade::new(&k.kt).seal(0, &plain, &[&k.t[..], &k.c, b"trailer"].concat());
    let file = [&k.header[..], &k.c, &chunks, &trailer].concat();
    assert_eq!(Some(file.len() as u64), file_length(p as u64));

    // What SPEC §6.6 says must happen.
    let seen_before = flags & 16 != 0;
    let replay = ts > NOW + MAX_SKEW || NOW.saturating_sub(ts) > MAX_AGE || seen_before;
    let valid_body = !misbound && fits
        && 4096.max(padme_spec(8 + len)) == p as u64
        && padded[8 + len as usize..].iter().all(|&b| b == 0);

    let seen = |x: &[u8; 32]| seen_before && *x == id;
    let policy = Policy { now: NOW, max_age: Some(MAX_AGE), seen: Some(&seen), max_size: None };
    let mut out = Vec::new();
    let senders = [f.bob.bundle().clone(), f.alice.bundle().clone()];
    let r = open(&f.alg, Cursor::new(&file), &mut out, &f.bob, &senders, &policy);
    match r {
        Err(Error::Replay(_)) => assert!(replay && out.is_empty()),
        Err(Error::Corrupt(_)) => assert!(!replay && !valid_body),
        Ok(o) => {
            assert!(!replay && valid_body, "opened a file the spec rejects");
            assert_eq!((o.sender, o.timestamp, o.id, o.length), (1, ts, id, len));
            assert!(out == padded[8..8 + len as usize], "wrong plaintext");
        }
        other => panic!("a correctly signed file gave {other:?}"),
    }
});

/// SPEC §4.4, written out separately from `rabet::pad`.
fn padme_spec(l: u64) -> u64 {
    if l < 2 { return l }
    let e = l.ilog2();
    let step = 1u64 << (e - (e.ilog2() + 1));
    l.div_ceil(step) * step
}
