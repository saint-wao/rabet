//! Sealing and opening files (SPEC §6).

use std::io::{self, Read, Seek, SeekFrom, Write};
use std::time::{Duration, Instant};

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::aead::{Cascade, OVERHEAD};
use crate::identity::*;
use crate::kdf::{dd, dk, dm, DualDigest, DD_LEN};
use crate::pad::{is_canonical, padded_length, MAX_MESSAGE};
use crate::Error;

pub const MAGIC: &[u8; 8] = b"RABET\x00\x03\x00";
pub const CHUNK: u64 = 65536;
pub const HEADER_LEN: usize = 8 + 2 + MLKEM_CT + FRODO_CT + X448_LEN + 8;
pub const COMMIT_LEN: usize = DD_LEN;
/// Suite number of sealed files. Suite 1 (up to 3.0.0-alpha.2) had a shorter
/// key commitment. Keys and public bundles are unchanged and stay at suite 1.
pub const FILE_SUITE: u16 = 2;
const TRAILER_PLAIN: usize = 8 + 32 + MLDSA_SIG + SLHDSA_SIG;
pub const TRAILER_LEN: usize = TRAILER_PLAIN + OVERHEAD;
/// Clock skew tolerated for timestamps from the future.
pub const MAX_SKEW: u64 = 300;

/// Length of the time slot in which `open` does all the work that depends on
/// who the expected senders are (SPEC §6.7). The work takes a few
/// milliseconds, so this leaves room for slower and busier machines.
pub const DECISION_SLOT: Duration = Duration::from_millis(20);

const H_P: usize = HEADER_LEN - 8;
const H_MLKEM: usize = 10;
const H_FRODO: usize = H_MLKEM + MLKEM_CT;
const H_X448: usize = H_FRODO + FRODO_CT;

fn chunk_count(p: u64) -> u64 {
    p.div_ceil(CHUNK)
}

/// Total file length for padded length `p`, or `None` on overflow.
pub fn file_length(p: u64) -> Option<u64> {
    let chunks = chunk_count(p).checked_mul(OVERHEAD as u64)?;
    (HEADER_LEN as u64 + COMMIT_LEN as u64 + TRAILER_LEN as u64)
        .checked_add(p)?
        .checked_add(chunks)
}

/// Exact sealed size for a message of `len` bytes.
pub fn sealed_length(len: u64) -> Option<u64> {
    file_length(padded_length(len)?)
}

/// Per-file keys. Every key lives in a zeroizing heap buffer, so moving a
/// `Keys` copies only pointers; cipher objects are built at the point of use
/// and dropped (and zeroed) immediately.
struct Keys {
    transcript: [u8; DD_LEN],
    commitment: [u8; COMMIT_LEN],
    body: Zeroizing<Vec<u8>>,
    trailer: Zeroizing<Vec<u8>>,
}

fn transcript(header: &[u8], fr: &[u8; DD_LEN], fs: &[u8; DD_LEN]) -> [u8; DD_LEN] {
    dd(b"rabet3/transcript", &[header, fr, fs])
}

fn master(secrets: &[&[u8]; 3], transcript: &[u8; DD_LEN]) -> Zeroizing<Vec<u8>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(4 * 3 + 32 + 32 + 56));
    for s in secrets {
        ikm.extend_from_slice(&(s.len() as u32).to_be_bytes());
        ikm.extend_from_slice(s);
    }
    dk(&ikm, transcript, 64, b"rabet3/master")
}

/// The commitment has its own key, so that publishing it exposes nothing that
/// protects the body or the trailer (SPEC §6.2).
fn commitment_of(master: &[u8], transcript: &[u8; DD_LEN]) -> [u8; COMMIT_LEN] {
    let key = dk(master, b"", 64, b"rabet3/commitment");
    dm(key[..].try_into().expect("64 bytes"), transcript)
}

fn derive(secrets: &[&[u8]; 3], header: &[u8], fr: &[u8; DD_LEN], fs: &[u8; DD_LEN]) -> Keys {
    let transcript = transcript(header, fr, fs);
    let master = master(secrets, &transcript);
    Keys {
        transcript,
        commitment: commitment_of(&master, &transcript),
        body: dk(&master, b"", 64, b"rabet3/body"),
        trailer: dk(&master, b"", 64, b"rabet3/trailer"),
    }
}

fn chunk_aad(keys: &Keys, index: u64, last: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(DD_LEN + COMMIT_LEN + 9);
    aad.extend_from_slice(&keys.transcript);
    aad.extend_from_slice(&keys.commitment);
    aad.extend_from_slice(&index.to_be_bytes());
    aad.push(u8::from(last));
    aad
}

fn trailer_aad(keys: &Keys) -> Vec<u8> {
    [&keys.transcript[..], &keys.commitment[..], b"trailer"].concat()
}

fn signed_digest(keys: &Keys, ts: u64, id: &[u8; 32], chunks: &[u8; DD_LEN]) -> [u8; DD_LEN] {
    dd(
        b"rabet3/signed",
        &[
            &keys.transcript,
            &keys.commitment,
            &ts.to_be_bytes(),
            id,
            chunks,
        ],
    )
}

/// Overwrite the stack below the caller with zeros. The libraries Rabet
/// uses (and the compiler) may leave copies of key material in stack frames
/// that are already dead; calling this right after the work returns reuses
/// that region and clears it. Best effort, not a guarantee.
#[inline(never)]
fn scrub_stack() {
    use zeroize::Zeroize;
    let mut area = [0u8; 128 * 1024];
    area.zeroize();
    std::hint::black_box(&area);
}

/// Fill `buf` completely from `r`, returning how many bytes were read before
/// end of input.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        match r.read(&mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// Overwrite `into` with `from` if `choice` is set, in constant time.
fn select(into: &mut [u8], from: &[u8], choice: Choice) {
    assert_eq!(into.len(), from.len());
    for (a, b) in into.iter_mut().zip(from) {
        a.conditional_assign(b, choice);
    }
}

/// Run `work`, including dropping everything it allocated, and return only
/// at the end of a time slot. If the work overruns, the next multiple of
/// `slot` is used, so the caller sees a whole number of slots either way.
/// This spins rather than sleeps, so that the processor time used does not
/// give away what the elapsed time hides.
fn in_fixed_slot<T>(slot: Duration, work: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let result = work();
    // Fuzzing needs speed, not timing. `cfg(fuzzing)` is set by cargo-fuzz only.
    if !cfg!(fuzzing) {
        let slots = start.elapsed().as_nanos() / slot.as_nanos() + 1;
        let end = slot * u32::try_from(slots).unwrap_or(u32::MAX);
        while start.elapsed() < end {
            std::hint::spin_loop();
        }
    }
    result
}

// -------------------------------------------------------------------- seal

#[derive(Debug, Clone)]
pub struct Sealed {
    pub id: [u8; 32],
    pub timestamp: u64,
    pub file_length: u64,
}

/// Seal exactly `len` bytes from `input` to `recipient`, signed by `sender`.
/// Fails if `input` holds fewer or more than `len` bytes.
pub fn seal<R: Read, W: Write>(
    alg: &Algorithms,
    input: R,
    len: u64,
    out: W,
    recipient: &Bundle,
    sender: &Identity,
    timestamp: u64,
) -> Result<Sealed, Error> {
    let result = seal_inner(alg, input, len, out, recipient, sender, timestamp);
    scrub_stack();
    result
}

#[inline(never)]
fn seal_inner<R: Read, W: Write>(
    alg: &Algorithms,
    mut input: R,
    len: u64,
    mut out: W,
    recipient: &Bundle,
    sender: &Identity,
    timestamp: u64,
) -> Result<Sealed, Error> {
    if len > MAX_MESSAGE {
        return Err(Error::TooLarge);
    }
    let p = padded_length(len).ok_or(Error::TooLarge)?;

    let (ct1, ss1) = alg.mlkem.encapsulate(recipient.mlkem())?;
    let (ct2, ss2) = alg.frodo.encapsulate(recipient.frodo())?;
    let (ct3, ss3) = x448_encapsulate(recipient.x448())?;

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&FILE_SUITE.to_be_bytes());
    header.extend_from_slice(&ct1);
    header.extend_from_slice(&ct2);
    header.extend_from_slice(&ct3);
    header.extend_from_slice(&p.to_be_bytes());
    debug_assert_eq!(header.len(), HEADER_LEN);

    let keys = derive(
        &[&ss1, &ss2, &ss3],
        &header,
        &recipient.fingerprint(),
        &sender.bundle().fingerprint(),
    );
    out.write_all(&header)?;
    out.write_all(&keys.commitment)?;

    let n = chunk_count(p);
    let mut digest = DualDigest::new(b"rabet3/chunks");
    let mut buf = Zeroizing::new(vec![0u8; CHUNK as usize]);
    let mut remaining = len;
    for i in 0..n {
        let size = (p - i * CHUNK).min(CHUNK) as usize;
        let piece = &mut buf[..size];
        piece.fill(0);
        let mut at = 0;
        if i == 0 {
            piece[..8].copy_from_slice(&len.to_be_bytes());
            at = 8;
        }
        let want = (remaining.min((size - at) as u64)) as usize;
        if read_full(&mut input, &mut piece[at..at + want])? != want {
            return Err(Error::InputChanged);
        }
        remaining -= want as u64;
        let sealed = Cascade::new(&keys.body).seal(i, piece, &chunk_aad(&keys, i, i + 1 == n));
        digest.update(&sealed);
        out.write_all(&sealed)?;
    }
    if remaining != 0 || read_full(&mut input, &mut [0u8; 1])? != 0 {
        return Err(Error::InputChanged);
    }

    let mut id = [0u8; 32];
    crate::random(&mut id)?;
    let signed = signed_digest(&keys, timestamp, &id, &digest.finish());
    let sig1 = alg.mldsa.sign(&signed, sender.mldsa())?;
    let sig2 = alg.slhdsa.sign(&signed, sender.slhdsa())?;
    let mut plain = Zeroizing::new(Vec::with_capacity(TRAILER_PLAIN));
    plain.extend_from_slice(&timestamp.to_be_bytes());
    plain.extend_from_slice(&id);
    plain.extend_from_slice(&sig1);
    plain.extend_from_slice(&sig2);
    out.write_all(&Cascade::new(&keys.trailer).seal(0, &plain, &trailer_aad(&keys)))?;
    out.flush()?;

    Ok(Sealed {
        id,
        timestamp,
        file_length: file_length(p).expect("bounded"),
    })
}

// -------------------------------------------------------------------- open

/// Returns true if a message id has already been accepted.
pub type SeenFn<'a> = &'a dyn Fn(&[u8; 32]) -> bool;

/// What the recipient is willing to accept (SPEC §6.6 steps 1 and 5).
pub struct Policy<'a> {
    /// Current Unix time in seconds.
    pub now: u64,
    /// Reject files whose timestamp is older than this many seconds.
    pub max_age: Option<u64>,
    /// Returns true if this message id has already been accepted.
    pub seen: Option<SeenFn<'a>>,
    /// Reject files larger than this many bytes, before any cryptography.
    pub max_size: Option<u64>,
}

impl Policy<'_> {
    /// No freshness rules and no size limit.
    pub fn permissive(now: u64) -> Policy<'static> {
        Policy {
            now,
            max_age: None,
            seen: None,
            max_size: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Opened {
    /// Index of the matching bundle in the `senders` list.
    pub sender: usize,
    pub timestamp: u64,
    pub id: [u8; 32],
    pub length: u64,
}

struct Verdict {
    /// The trailer decrypted and both signatures verify.
    authentic: bool,
    timestamp: u64,
    id: [u8; 32],
}

/// Open the trailer and check both signatures (SPEC §6.6 steps 3 and 4). If
/// the trailer does not decrypt, the checks still run, on zeros. The time
/// this takes is **not** constant; call it inside `in_fixed_slot`.
#[inline(never)]
fn check_trailer(
    alg: &Algorithms,
    keys: &Keys,
    trailer: &[u8],
    chunks: &[u8; DD_LEN],
    mldsa_pk: &[u8],
    slhdsa_pk: &[u8],
) -> Verdict {
    let opened = Cascade::new(&keys.trailer).open(0, trailer, &trailer_aad(keys));
    let trailer_ok = opened.is_some();
    let plain = Zeroizing::new(opened.unwrap_or_else(|| vec![0u8; TRAILER_PLAIN]));
    let timestamp = u64::from_be_bytes(plain[..8].try_into().unwrap());
    let id: [u8; 32] = plain[8..40].try_into().unwrap();
    let signed = signed_digest(keys, timestamp, &id, chunks);
    let ok1 = alg
        .mldsa
        .verify(&signed, &plain[40..40 + MLDSA_SIG], mldsa_pk);
    let ok2 = alg
        .slhdsa
        .verify(&signed, &plain[40 + MLDSA_SIG..], slhdsa_pk);
    Verdict {
        authentic: trailer_ok & ok1 & ok2,
        timestamp,
        id,
    }
}

fn read_at<R: Read + Seek>(r: &mut R, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
    r.seek(SeekFrom::Start(offset))?;
    if read_full(r, buf)? != buf.len() {
        return Err(Error::InputChanged);
    }
    Ok(())
}

/// Open a sealed file sent to `recipient` by any one of `senders`.
///
/// The error returned, and as far as practical the time taken, are the same
/// for every rejected file of a given length, so that
/// someone who is not the recipient cannot learn the recipient's list of
/// senders by watching how a crafted file is rejected (SPEC §6.7).
///
/// Plaintext is written to `out` during the final pass and **is not
/// authentic unless this returns `Ok`**: callers must stage it and discard it
/// on error.
pub fn open<R: Read + Seek, W: Write>(
    alg: &Algorithms,
    input: R,
    out: W,
    recipient: &Identity,
    senders: &[Bundle],
    policy: &Policy<'_>,
) -> Result<Opened, Error> {
    let result = open_inner(alg, input, out, recipient, senders, policy);
    scrub_stack();
    result
}

#[inline(never)]
fn open_inner<R: Read + Seek, W: Write>(
    alg: &Algorithms,
    mut input: R,
    mut out: W,
    recipient: &Identity,
    senders: &[Bundle],
    policy: &Policy<'_>,
) -> Result<Opened, Error> {
    // Step 1: structure, from public data only.
    let total = input.seek(SeekFrom::End(0))?;
    if total < (HEADER_LEN + COMMIT_LEN + TRAILER_LEN) as u64 {
        return Err(Error::Format("too short to be a Rabet 3 file"));
    }
    if policy.max_size.is_some_and(|max| total > max) {
        return Err(Error::Format("larger than the allowed size"));
    }
    let mut header = vec![0u8; HEADER_LEN];
    read_at(&mut input, 0, &mut header)?;
    if &header[..8] != MAGIC {
        return Err(Error::Format("not a Rabet 3 file"));
    }
    if header[8..10] == [0, 1] {
        return Err(Error::Format(
            "made by Rabet 3.0.0-alpha.2 or earlier; open it with that version",
        ));
    }
    if header[8..10] != FILE_SUITE.to_be_bytes() {
        return Err(Error::Format("unsupported suite"));
    }
    let p = u64::from_be_bytes(header[H_P..].try_into().unwrap());
    if !is_canonical(p) || file_length(p) != Some(total) {
        return Err(Error::Format("length fields are inconsistent"));
    }
    if senders.is_empty() {
        return Err(Error::Open);
    }
    let mut commitment = [0u8; COMMIT_LEN];
    read_at(&mut input, HEADER_LEN as u64, &mut commitment)?;

    // Step 2: key recovery. Decapsulation failures depend only on the public
    // header, so they may return early.
    let ss1 = alg
        .mlkem
        .decapsulate(&header[H_MLKEM..H_FRODO], recipient.mlkem());
    let ss2 = alg
        .frodo
        .decapsulate(&header[H_FRODO..H_X448], recipient.frodo());
    let ss3 = x448_decapsulate(&header[H_X448..H_P], recipient.x448());
    let (ss1, ss2, ss3) = match (ss1, ss2, ss3) {
        (Ok(a), Ok(b), Some(c)) => (a, b, c),
        _ => return Err(Error::Open),
    };
    let secrets: [&[u8]; 3] = [&ss1, &ss2, &ss3];

    // Every candidate is tried, with no early exit, and the first match is
    // selected in constant time, by copying: nothing is indexed by `chosen`
    // until the file has been accepted.
    let fr = recipient.bundle().fingerprint();
    let fingerprints: Vec<[u8; DD_LEN]> = senders.iter().map(Bundle::fingerprint).collect();
    let mut found = Choice::from(0);
    let mut chosen = 0u32;
    let mut fs = fingerprints[0];
    let mut mldsa_pk = senders[0].mldsa().to_vec();
    let mut slhdsa_pk = senders[0].slhdsa().to_vec();
    for (index, candidate) in fingerprints.iter().enumerate() {
        let t = transcript(&header, &fr, candidate);
        let c = commitment_of(&master(&secrets, &t), &t);
        let first_match = c.ct_eq(&commitment[..]) & !found;
        chosen.conditional_assign(&(index as u32), first_match);
        select(&mut fs, candidate, first_match);
        select(&mut mldsa_pk, senders[index].mldsa(), first_match);
        select(&mut slhdsa_pk, senders[index].slhdsa(), first_match);
        found |= first_match;
    }

    // Hash the chunk region first: this depends only on the file.
    let mut trailer = vec![0u8; TRAILER_LEN];
    read_at(&mut input, total - TRAILER_LEN as u64, &mut trailer)?;
    let n = chunk_count(p);
    let body_start = (HEADER_LEN + COMMIT_LEN) as u64;
    let chunk_len = |i: u64| (p - i * CHUNK).min(CHUNK) as usize + OVERHEAD;
    let mut buf = vec![0u8; CHUNK as usize + OVERHEAD];
    input.seek(SeekFrom::Start(body_start))?;
    let mut digest = DualDigest::new(b"rabet3/chunks");
    for i in 0..n {
        let c = &mut buf[..chunk_len(i)];
        if read_full(&mut input, c)? != c.len() {
            return Err(Error::InputChanged);
        }
        digest.update(c);
    }
    let first_digest = digest.finish();

    // Steps 3 and 4. How long these take depends on whether a sender
    // matched and on whose key is checked, and neither can be made constant:
    // an outsider can write the trailer, and signature checks take a time
    // that depends on the signature, the message and the key. So the result
    // is held back until the end of a fixed slot.
    let (keys, verdict) = in_fixed_slot(DECISION_SLOT, || {
        let keys = derive(&secrets, &header, &fr, &fs);
        let verdict = check_trailer(alg, &keys, &trailer, &first_digest, &mldsa_pk, &slhdsa_pk);
        (keys, verdict)
    });
    if !(bool::from(found) & verdict.authentic) {
        // One error for "not for you", "not from them", "damaged" and
        // "forged": an outsider must not learn which.
        return Err(Error::Open);
    }
    let Verdict { timestamp, id, .. } = verdict;

    // Step 5: freshness. Only an authentic file from an expected sender
    // reaches this point.
    if timestamp > policy.now.saturating_add(MAX_SKEW) {
        return Err(Error::Replay("timestamp is in the future"));
    }
    if let Some(max) = policy.max_age {
        if policy.now.saturating_sub(timestamp) > max {
            return Err(Error::Replay("file is older than the allowed age"));
        }
    }
    if let Some(seen) = policy.seen {
        if seen(&id) {
            return Err(Error::Replay("this file has been opened before"));
        }
    }

    // Step 6: decrypt, re-hashing the chunks so that a file changed between
    // the two passes is caught.
    input.seek(SeekFrom::Start(body_start))?;
    let mut digest = DualDigest::new(b"rabet3/chunks");
    let mut length = 0u64;
    let mut remaining = 0u64;
    for i in 0..n {
        let c = &mut buf[..chunk_len(i)];
        if read_full(&mut input, c)? != c.len() {
            return Err(Error::InputChanged);
        }
        digest.update(c);
        let piece = Zeroizing::new(
            Cascade::new(&keys.body)
                .open(i, c, &chunk_aad(&keys, i, i + 1 == n))
                .ok_or(Error::Corrupt("a chunk does not decrypt"))?,
        );
        let mut at = 0;
        if i == 0 {
            length = u64::from_be_bytes(piece[..8].try_into().unwrap());
            // padded_length rejects lengths over 2^40 (SPEC §6.6 step 6).
            if padded_length(length) != Some(p) {
                return Err(Error::Corrupt("length prefix does not match the padding"));
            }
            remaining = length;
            at = 8;
        }
        let take = remaining.min((piece.len() - at) as u64) as usize;
        out.write_all(&piece[at..at + take])?;
        remaining -= take as u64;
        if piece[at + take..].iter().any(|&b| b != 0) {
            return Err(Error::Corrupt("padding is not zero"));
        }
    }
    if digest.finish() != first_digest {
        return Err(Error::InputChanged);
    }
    out.flush()?;
    Ok(Opened {
        sender: chosen as usize,
        timestamp,
        id,
        length,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_ends_on_a_slot_boundary() {
        let slot = Duration::from_millis(30);
        for (busy, slots) in [(0u64, 1u32), (10, 1), (40, 2)] {
            let start = Instant::now();
            in_fixed_slot(slot, || std::thread::sleep(Duration::from_millis(busy)));
            assert!(start.elapsed() >= slot * slots, "{busy} ms returned early");
        }
    }

    #[test]
    fn select_copies_only_when_chosen() {
        let mut a = [1u8, 2, 3];
        select(&mut a, &[7, 8, 9], Choice::from(0));
        assert_eq!(a, [1, 2, 3]);
        select(&mut a, &[7, 8, 9], Choice::from(1));
        assert_eq!(a, [7, 8, 9]);
    }
}
