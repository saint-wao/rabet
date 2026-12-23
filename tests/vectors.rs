//! Published test vectors (`vectors/`).
//!
//! `check_vectors` runs in every `cargo test`. To regenerate, run
//! `RABET_WRITE_VECTORS=1 cargo test --test vectors -- --ignored generate`
//! and then `python3 -I interop/craft_vectors.py vectors` for the vectors
//! only a misbehaving party can produce.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use rabet::aead::Cascade;
use rabet::format::{COMMIT_LEN, HEADER_LEN, TRAILER_LEN};
use rabet::kdf::{dd, dk, dm};
use rabet::pad::padded_length;
use rabet::{keyfile, open, seal, Algorithms, Bundle, Error, Policy};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const NOW: u64 = 1_800_000_000;

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors")
}

fn primitive_vectors() -> Value {
    let key: Vec<u8> = (0u8..64).collect();
    let lengths: Vec<Value> = [0u64, 1, 4088, 4089, 10_000, 65_536, 1_000_000, 1 << 40]
        .iter()
        .map(|&n| json!([n, padded_length(n).unwrap()]))
        .collect();
    json!({
        "dd": {"label": "rabet3/test", "data": hex::encode(b"abc"),
               "out": hex::encode(dd(b"rabet3/test", &[b"abc"]))},
        "dk": {"ikm": hex::encode(b"input key"), "info": hex::encode(b"context"), "len": 100,
               "label": "rabet3/test", "out": hex::encode(&*dk(b"input key", b"context", 100, b"rabet3/test"))},
        "dm": {"key": hex::encode(&key), "data": hex::encode(b"abc"),
               "out": hex::encode(dm(key[..].try_into().unwrap(), b"abc"))},
        "cascade": {"key": hex::encode(&key), "index": 7, "aad": hex::encode(b"aad"),
                    "plaintext": hex::encode(b"Rabet 3 cascade"),
                    "ciphertext": hex::encode(Cascade::new(&key).seal(7, b"Rabet 3 cascade", b"aad"))},
        "padded_length": lengths,
    })
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[test]
#[ignore]
fn generate() {
    if std::env::var("RABET_WRITE_VECTORS").is_err() {
        return;
    }
    let alg = Algorithms::load().unwrap();
    let d = dir();
    fs::create_dir_all(&d).unwrap();
    // Keys that are already there are kept.
    let ids: Vec<_> = ["alice", "bob", "carol"]
        .iter()
        .map(|name| match fs::read(d.join(format!("{name}.rkey"))) {
            Ok(key) => keyfile::open_identity(&alg, &key, None).unwrap(),
            Err(_) => rabet::Identity::generate(&alg).unwrap(),
        })
        .collect();
    for (name, id) in ["alice", "bob", "carol"].iter().zip(&ids) {
        fs::write(
            d.join(format!("{name}.rkey")),
            keyfile::seal_identity(id, None).unwrap(),
        )
        .unwrap();
        fs::write(d.join(format!("{name}.rpub")), id.bundle().as_bytes()).unwrap();
    }
    let (alice, bob) = (&ids[0], &ids[1]);

    let mut cases = Vec::new();
    let mut seal_msg = |name: &str, msg: &[u8]| -> Vec<u8> {
        let mut out = Vec::new();
        seal(
            &alg,
            msg,
            msg.len() as u64,
            &mut out,
            bob.bundle(),
            alice,
            NOW,
        )
        .unwrap();
        fs::write(d.join(name), &out).unwrap();
        cases.push(json!({"file": name, "from": "alice.rpub", "expect": "ok",
                          "plaintext_sha256": sha256_hex(msg), "length": msg.len()}));
        out
    };
    seal_msg("valid-empty.rabet", b"");
    let msg: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
    let base = seal_msg("valid-70000.rabet", &msg);

    let mut negative = |name: &str, data: Vec<u8>, from: &str, expect: &str| {
        fs::write(d.join(name), data).unwrap();
        cases.push(json!({"file": name, "from": from, "expect": expect}));
    };
    let flip = |at: usize| {
        let mut f = base.clone();
        f[at] ^= 1;
        f
    };
    let body = HEADER_LEN + COMMIT_LEN;
    negative("bad-magic.rabet", flip(0), "alice.rpub", "Format");
    negative(
        "truncated.rabet",
        base[..base.len() - 1].to_vec(),
        "alice.rpub",
        "Format",
    );
    negative(
        "extended.rabet",
        [&base[..], &[0]].concat(),
        "alice.rpub",
        "Format",
    );
    let mut noncanon = base.clone();
    noncanon[HEADER_LEN - 8..HEADER_LEN].copy_from_slice(&65_537u64.to_be_bytes());
    negative(
        "noncanonical-length.rabet",
        noncanon,
        "alice.rpub",
        "Format",
    );
    let mut old = base.clone();
    old[8..10].copy_from_slice(&[0, 1]);
    negative("suite-1.rabet", old, "alice.rpub", "Format");
    negative("mlkem-flipped.rabet", flip(10), "alice.rpub", "Open");
    negative(
        "frodo-flipped.rabet",
        flip(10 + 1568 + 9000),
        "alice.rpub",
        "Open",
    );
    negative(
        "x448-flipped.rabet",
        flip(HEADER_LEN - 20),
        "alice.rpub",
        "Open",
    );
    negative(
        "commitment-flipped.rabet",
        flip(HEADER_LEN + 5),
        "alice.rpub",
        "Open",
    );
    negative(
        "commitment-second-half-flipped.rabet",
        flip(HEADER_LEN + 64 + 5),
        "alice.rpub",
        "Open",
    );
    negative(
        "chunk0-flipped.rabet",
        flip(body + 100),
        "alice.rpub",
        "Open",
    );
    negative(
        "chunk1-flipped.rabet",
        flip(body + 65_536 + 32 + 100),
        "alice.rpub",
        "Open",
    );
    negative(
        "trailer-flipped.rabet",
        flip(base.len() - TRAILER_LEN + 3),
        "alice.rpub",
        "Open",
    );
    negative("wrong-sender.rabet", base.clone(), "carol.rpub", "Open");

    let manifest = json!({
        "format": "Rabet 3 test vectors",
        "recipient_key": "bob.rkey",
        "now": NOW,
        "max_skew": 300,
        "primitives": primitive_vectors(),
        "cases": cases,
    });
    fs::write(
        d.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
}

fn error_class(e: &Error) -> &'static str {
    match e {
        Error::Format(_) => "Format",
        Error::Open => "Open",
        Error::Replay(_) => "Replay",
        Error::Corrupt(_) => "Corrupt",
        _ => "Other",
    }
}

#[test]
fn check_vectors() {
    let d = dir();
    let manifest: Value =
        serde_json::from_slice(&fs::read(d.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(
        manifest["primitives"],
        primitive_vectors(),
        "primitive vectors changed"
    );

    let alg = Algorithms::load().unwrap();
    let key = fs::read(d.join(manifest["recipient_key"].as_str().unwrap())).unwrap();
    let bob = keyfile::open_identity(&alg, &key, None).unwrap();
    let now = manifest["now"].as_u64().unwrap();
    let cases = manifest["cases"].as_array().unwrap();
    assert!(cases.len() >= 23, "manifest is missing the crafted vectors");
    for case in cases {
        let name = case["file"].as_str().unwrap();
        let from =
            Bundle::from_bytes(&fs::read(d.join(case["from"].as_str().unwrap())).unwrap()).unwrap();
        let data = fs::read(d.join(name)).unwrap();
        let mut out = Vec::new();
        let fresh = Policy::permissive(now);
        let result = open(&alg, Cursor::new(&data), &mut out, &bob, &[from], &fresh);
        match (case["expect"].as_str().unwrap(), result) {
            ("ok", Ok(opened)) => {
                assert_eq!(
                    sha256_hex(&out),
                    case["plaintext_sha256"].as_str().unwrap(),
                    "{name}"
                );
                assert_eq!(opened.length, case["length"].as_u64().unwrap(), "{name}");
            }
            (expected, Err(e)) => assert_eq!(error_class(&e), expected, "{name}: {e}"),
            (expected, Ok(_)) => panic!("{name}: opened, expected {expected}"),
        }
    }
}
