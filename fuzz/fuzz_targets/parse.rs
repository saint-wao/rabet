//! Public-key and key-file parsers on arbitrary input.
#![no_main]
use libfuzzer_sys::fuzz_target;
use rabet::{keyfile, Algorithms, Bundle};

fuzz_target!(|data: &[u8]| {
    let _ = Bundle::from_bytes(data);
    // Only mode-0 key files: a mode-1 file may legitimately ask Argon2id for
    // gigabytes, which is a property of the user's own key, not a bug.
    if data.get(8) != Some(&1) {
        let alg = Algorithms::load().unwrap();
        let _ = keyfile::open_identity(&alg, data, None);
    }
    let _ = keyfile::inspect(data);
});
