//! Feed damaged versions of a fixed, published sealed file to `open`.
//! Keys and file come from `vectors/`, so saved crash inputs reproduce.
//!
//! Input: op (1 byte) || offset (4 bytes, little-endian) || data.
//!   op % 4:  0, 1 overwrite; 2 truncate, then append; 3 insert.
//!   op & 4:  afterwards make the length and the header's length field agree,
//!            so the file passes the structure check and reaches the
//!            decapsulation, trailer and signature code.
#![no_main]
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use rabet::format::{file_length, CHUNK, COMMIT_LEN, HEADER_LEN, TRAILER_LEN};
use rabet::pad::{padme, MIN_PADDED};
use rabet::{keyfile, open, Algorithms, Bundle, Error, Identity, Policy};

/// `now` in vectors/manifest.json.
const NOW: u64 = 1_800_000_000;

struct Fixture { alg: Algorithms, bob: Identity, alice: Bundle, file: Vec<u8> }

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vectors");
        let read = |name: &str| std::fs::read(dir.join(name)).expect("vectors/ is missing");
        let alg = Algorithms::load().unwrap();
        let bob = keyfile::open_identity(&alg, &read("bob.rkey"), None).unwrap();
        let alice = Bundle::from_bytes(&read("alice.rpub")).unwrap();
        let file = read("valid-70000.rabet"); // two chunks
        Fixture { alg, bob, alice, file }
    })
}

/// Resize the body to the nearest valid length, keeping the trailer at the
/// end, and write that length into the header. An undamaged file is unchanged.
fn repair_length(file: &mut Vec<u8>) {
    let front = HEADER_LEN + COMMIT_LEN;
    let trailer = file.split_off(file.len().saturating_sub(TRAILER_LEN).max(front.min(file.len())));
    let body = file.len().saturating_sub(front) as u64;
    let tags = 32 * body.div_ceil(CHUNK + 32);
    let p = padme(body.saturating_sub(tags).max(MIN_PADDED));
    let total = file_length(p).unwrap() as usize;
    file.resize(total - TRAILER_LEN, 0);
    file.extend_from_slice(&trailer);
    file.resize(total, 0);
    file[HEADER_LEN - 8..HEADER_LEN].copy_from_slice(&p.to_be_bytes());
}

fuzz_target!(|data: &[u8]| {
    let f = fixture();
    let mut file = f.file.clone();
    let mut repaired = false;
    if data.len() >= 5 {
        let at = u32::from_le_bytes(data[1..5].try_into().unwrap()) as usize % file.len();
        let rest = &data[5..];
        match data[0] % 4 {
            0 | 1 => {
                for (i, b) in rest.iter().enumerate() {
                    if at + i < file.len() { file[at + i] = *b } else { file.push(*b) }
                }
            }
            2 => { file.truncate(at); file.extend_from_slice(rest); }
            _ => { file.splice(at..at, rest.iter().copied()); }
        }
        if data[0] & 4 != 0 {
            repair_length(&mut file);
            repaired = true;
        }
    }
    let policy = Policy::permissive(NOW);
    let mut out = Vec::new();
    let r = open(&f.alg, Cursor::new(&file), &mut out, &f.bob, std::slice::from_ref(&f.alice), &policy);
    if file == f.file {
        assert!(r.is_ok(), "the untouched vector failed to open");
        return;
    }
    assert!(out.is_empty(), "a damaged file wrote output");
    match r {
        Err(Error::Open) => {}
        Err(Error::Format(why)) => {
            // Repair must really get past the length check.
            assert!(!repaired || !why.contains("length"), "repair did not work: {why}");
        }
        // Replay and Corrupt are only for files the sender really signed.
        other => panic!("a damaged file gave {other:?}"),
    }
});
