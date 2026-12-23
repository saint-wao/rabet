//! Padmé length padding (SPEC §4.4).

/// Smallest padded length; hides the size of every message under ~4 KiB.
pub const MIN_PADDED: u64 = 4096;
/// Largest message length the format accepts: 1 TiB.
pub const MAX_MESSAGE: u64 = 1 << 40;

fn floor_log2(x: u64) -> u32 {
    63 - x.leading_zeros()
}

/// Round `len` up to its Padmé length. Defined for every input: where the
/// result would not fit in 64 bits (above about 2^63) it is `u64::MAX`. Rabet
/// itself never goes above `max_padded()`.
pub fn padme(len: u64) -> u64 {
    if len < 2 {
        return len;
    }
    let e = floor_log2(len);
    let s = floor_log2(u64::from(e)) + 1;
    let mask = (1u64 << (e - s)) - 1;
    match len.checked_add(mask) {
        Some(sum) => sum & !mask,
        None => u64::MAX,
    }
}

/// Padded length for a message of `n` bytes. `None` if `n` is too large.
pub fn padded_length(n: u64) -> Option<u64> {
    if n > MAX_MESSAGE {
        return None;
    }
    Some(padme(8 + n).max(MIN_PADDED))
}

/// The largest padded length any valid file can carry.
pub fn max_padded() -> u64 {
    padded_length(MAX_MESSAGE).expect("in range")
}

/// Whether `p` can be the padded length of some valid file.
pub fn is_canonical(p: u64) -> bool {
    (MIN_PADDED..=max_padded()).contains(&p) && padme(p) == p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_values() {
        assert_eq!(padme(0), 0);
        assert_eq!(padme(1), 1);
        assert_eq!(padme(9), 10);
        assert_eq!(padme(1000), 1024);
        assert_eq!(padme(1025), 1088);
        assert_eq!(padded_length(0), Some(4096));
        assert_eq!(padded_length(4088), Some(4096));
        assert_eq!(padded_length(4089), Some(4352));
        assert_eq!(padded_length(MAX_MESSAGE + 1), None);
    }

    #[test]
    fn padme_is_defined_for_every_input() {
        assert_eq!(padme(u64::MAX), u64::MAX);
        for shift in 0..64 {
            for x in [(1u64 << shift) - 1, 1 << shift, (1 << shift) | 1] {
                assert!(padme(x) >= x);
                assert_eq!(padme(padme(x)), padme(x));
            }
        }
    }

    #[test]
    fn padme_is_idempotent_and_monotone() {
        let mut last = 0;
        for n in 0..200_000u64 {
            let p = padded_length(n).unwrap();
            assert!(p >= n + 8 && p >= last);
            assert_eq!(padme(p), p);
            assert!(is_canonical(p));
            last = p;
        }
    }

    #[test]
    fn canonical_values_are_exactly_the_reachable_ones() {
        // Every canonical value in a range is produced by some message length.
        for p in 4096..40_000u64 {
            if is_canonical(p) {
                assert_eq!(padded_length(p - 8), Some(p));
            }
        }
    }
}

/// Proofs for all inputs, not samples. This file has no dependencies, so
/// `kani src/pad.rs` checks it on its own.
#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn padme_is_total_and_never_shrinks() {
        let x: u64 = kani::any();
        assert!(padme(x) >= x);
    }

    #[kani::proof]
    fn padme_is_idempotent() {
        let x: u64 = kani::any();
        kani::assume(x <= max_padded());
        assert_eq!(padme(padme(x)), padme(x));
    }

    #[kani::proof]
    fn padded_lengths_are_canonical_and_fit() {
        let n: u64 = kani::any();
        match padded_length(n) {
            None => assert!(n > MAX_MESSAGE),
            Some(p) => assert!(p >= 8 + n && is_canonical(p)),
        }
    }

    #[kani::proof]
    fn canonical_lengths_are_reachable() {
        let p: u64 = kani::any();
        if is_canonical(p) {
            // The largest one needs the cap: p - 8 is over the message limit.
            assert_eq!(padded_length((p - 8).min(MAX_MESSAGE)), Some(p));
        }
    }
}
