# Rabet 3 — Specification

Status: draft 4, 2026-12-23. Not reviewed by anyone outside this project. Format version 3: file suite 2, key suite 1.

Rabet 3 does one job: **encrypt a file to one recipient, signed by one
sender, so that an observer cannot tell who either of them is**, using only
standardised algorithms and staying secure if any one of three unrelated
key-exchange families survives.

This document is normative. An implementation that follows it byte for byte
must interoperate with every other; the test vectors in `vectors/` are part of
it.

---

## 1. Scope

### 1.1 Goals

| Property | Holds against | Under the assumption that |
|---|---|---|
| **Confidentiality** of content, exact length, timestamp, signatures | anyone without the recipient's secret key | at least one of ML-KEM-1024, FrodoKEM-1344, X448 is secure; **and** HKDF over SHA3-512 or over SHA-512 behaves as a random oracle; **and** AES-256 or ChaCha20 is secure |
| **Sender authenticity and integrity** | anyone without the sender's secret key, including the recipient | ML-DSA-87 **or** SLH-DSA-SHA2-256s is unforgeable (both must verify) |
| **Sender and recipient anonymity** | passive observers and active attackers who are not the recipient | the confidentiality assumptions, and that the three KEMs are anonymous (ciphertexts do not identify the public key) |
| **Length hiding** | everyone except the recipient | — (Padmé leaks O(log log M) bits of size) |
| **Freshness** | replays older than a caller-chosen age, and repeats the caller has recorded | sender's clock within 300 s of the recipient's |

### 1.2 Non-goals

Rabet 3 deliberately does **not** provide, and must not be described as
providing:

- **Forward secrecy.** A recipient secret key that leaks later opens every
  file ever sealed to it.
- **Deniability.** The recipient can prove to a third party what the sender
  sealed (by revealing the master secret; the key commitment makes the proof
  binding).
- **Multiple recipients.** One file, one recipient.
- **Streaming decryption from an unseekable source.** Opening needs two
  passes over the file.
- **Hiding that Rabet is in use.** The file has a fixed magic number.
- **Binding people to keys.** Rabet authenticates keys, not names. A party
  who publishes someone else's bundle as their own can get a sender to seal
  a file "to them" that only the bundle's real owner can open, and that owner
  will correctly see it as from that sender (an unknown key-share; found by
  the Tamarin model, see formal/README.md). Users must check fingerprints
  with the person they belong to.
- **Endpoint security.** Nothing here protects against malware on either
  machine.

Removed relative to Rabet 2, and not to be reintroduced without a new review:
one-time-pad mode, the hand-written Keccak/KMAC, AES-GCM-SIV, a configurable
chunk size, separate key files for encryption and signing keys.

---

## 2. Notation

- `||` concatenation; `x[a:b]` bytes `a` (inclusive) to `b` (exclusive).
- `BE16(n)`, `BE32(n)`, `BE64(n)`: big-endian unsigned encodings.
- `LP(x) = BE32(len(x)) || x`.
- `Z(n)`: `n` zero bytes. `ASCII("...")`: the bytes of an ASCII string.
- `SHA3-512`, `SHA-512`: FIPS 202 / FIPS 180-4.
- `HKDF-H(salt, ikm, info, L)`: RFC 5869 with hash `H`, salt explicitly
  `Z(64)` throughout this document.
- All lengths are in bytes.

## 3. Algorithms

The same algorithms are used by key suite 1 (public bundles and secret keys)
and file suite 2 (sealed files). File suite 1, used up to 3.0.0-alpha.2, had
a 64-byte key commitment and must be refused with `Format`.

| Role | Algorithm | Public key | Secret key | Ciphertext / signature |
|---|---|---|---|---|
| KEM 1 | ML-KEM-1024 (FIPS 203) | 1568 | 3168 | 1568 (shared secret 32) |
| KEM 2 | FrodoKEM-1344-SHAKE (ISO/IEC 18033-2 Amd 2) | 21520 | 43088 | 21696 (shared secret 32) |
| KEM 3 | X448 (RFC 7748) as a KEM, §5.2 | 56 | 56 | 56 (shared secret 56) |
| Signature 1 | ML-DSA-87 (FIPS 204), pure, empty context | 2592 | 4896 | 4627 |
| Signature 2 | SLH-DSA-SHA2-256s (FIPS 205), pure, empty context | 64 | 128 | 29792 |
| AEAD inner | AES-256-GCM (SP 800-38D), 12-byte nonce, 16-byte tag | | | |
| AEAD outer | ChaCha20-Poly1305 (RFC 8439) | | | |
| Hashes | SHA3-512, SHA-512 | | | |
| Passphrase KDF | Argon2id (RFC 9106) | | | |

Secret-key byte layouts for the post-quantum algorithms are those of liboqs
0.17, which follow the respective standards. FrodoKEM is the standard
("salted") variant, never eFrodoKEM: Rabet recipient keys are long-term.

## 4. Primitives built from the algorithms

### 4.1 Dual digest (128 bytes)

```
DD(label, data) = SHA3-512(LP(label) || data) || SHA-512(LP(label) || data)
```

Collision-resistant if either hash is.

### 4.2 Dual KDF

```
DK(ikm, info, L, label):
    i = LP(label) || LP(info) || BE16(L)
    return HKDF-SHA3-512(Z(64), ikm, i, L)  XOR  HKDF-SHA-512(Z(64), ikm, i, L)
```

`L` is at most 255 × 64. The XOR of two KDFs sharing an input key is a
heuristic combiner: unpredictable if either side is, unless the two hash
functions fail in correlated ways.

### 4.3 Cascade AEAD

Key material `K` is 64 bytes; `k1 = K[0:32]`, `k2 = K[32:64]`. For a 64-bit
index `i`, `N(i) = Z(4) || BE64(i)`.

```
Seal(K, i, pt, aad) = ChaCha20-Poly1305.Enc(k2, N(i), AES-256-GCM.Enc(k1, N(i), pt, aad), aad)
Open(K, i, ct, aad) = AES-256-GCM.Dec(k1, N(i), ChaCha20-Poly1305.Dec(k2, N(i), ct, aad), aad)
```

Overhead is 32 bytes. Every `K` in this document is derived freshly per file
and per purpose, and `i` never repeats under one `K`, so nonce reuse cannot
occur; for that reason the audited AES-256-GCM is preferred to AES-GCM-SIV.

### 4.4 Padmé

```
padme(L):
    if L < 2: return L
    E = floor(log2(L))
    S = floor(log2(E)) + 1
    mask = 2^(E - S) - 1
    return (L + mask) AND NOT mask

padded_length(n) = max(4096, padme(8 + n))
pad(M) = BE64(len(M)) || M || Z(padded_length(len(M)) - 8 - len(M))
```

A value `P` is a **canonical padded length** iff `P >= 4096` and
`padme(P) = P`. Every such value up to
`padded_length(2^40)` is `padded_length(min(P - 8, 2^40))`, and only such
values can appear in a valid file. `len(M)` must not exceed `2^40`.

### 4.5 Dual MAC

```
DM(key, data) = HMAC-SHA3-512(key, data) || HMAC-SHA-512(key, data)
```

`key` is 64 bytes and is used for nothing else. The halves are joined, so two
different inputs collide only if both hash functions are broken together.
The price is that each half rests on one hash alone, which is why the key must
be a separate one.

## 5. Identities

### 5.1 Public bundle (25810 bytes)

```
Bundle = ASCII("RABET3PK") || BE16(1) || pk_mlkem || pk_frodo || pk_x448 || pk_mldsa || pk_slhdsa
```

Fields have the fixed sizes of §3 and no length prefixes. A decoder rejects
any other total length, magic or suite.

```
Fingerprint(B) = DD(ASCII("rabet3/fingerprint"), B)        (128 bytes)
```

For display, implementations show the first 16 bytes in lowercase hex.

### 5.2 X448 as a KEM

```
Encap(pk):  e = random 56 bytes;  ct = X448(e, 9);  ss = X448(e, pk)
Decap(ct, sk): ss = X448(sk, ct)
```

If `ss` is 56 zero bytes (a small-order input), the operation fails.

### 5.3 Identity secret (77156 bytes)

```
Secret = ASCII("RABET3SK") || BE16(1) || sk_mlkem || sk_frodo || sk_x448 || sk_mldsa || sk_slhdsa || Bundle
```

When loading a secret, implementations check that it matches its embedded
bundle: the X448 public key is recomputed; each KEM must decapsulate a fresh
encapsulation to the same secret; ML-DSA must verify a probe signature; and
the last 64 bytes of the SLH-DSA secret (PK.seed || PK.root, per FIPS 205)
must equal the SLH-DSA public key.

### 5.4 Key file

```
KeyFile = ASCII("RABET3KF") || mode(1 byte) || body
mode 0x00 (unprotected):  body = Secret
mode 0x01 (Argon2id):     body = BE32(m_kib) || BE32(t) || BE32(p) || salt(32) || Seal(Kk, 0, Secret, A)
    where A  = every byte of KeyFile before Seal(...)
          s  = Argon2id(password = UTF-8(NFC(passphrase)), salt, m_kib, t, p, length 64, version 0x13)
          Kk = DK(s, "", 64, ASCII("rabet3/keyfile"))
```

Decoders reject `p` outside 1..64, `m_kib` outside `8p .. 8388608`, `t`
outside 1..64. Encoders refuse anything weaker than RFC 9106's two
recommendations: `(m_kib >= 2097152 and t >= 1)` or `(m_kib >= 65536 and t >= 3)`.
Unprotected files are written only on explicit request. Decoders accept
weaker costs within the caps, since the file is the user's own, but should
warn when a file is below the encoder floor.

`NFC` is Unicode Normalization Form C as defined in Unicode 13.0 or any later
version. Unicode's stability policy guarantees that text made only of
characters assigned in one version normalises the same way in every later
one. Encoders therefore **refuse passphrases containing any code point that
Unicode 13.0 leaves unassigned (General_Category Cn), or any above U+FFFF**.
Decoders normalise with whatever version they have, 13.0 or later.

## 6. The sealed file

### 6.1 Layout

```
File    = Header || C || Chunk_0 || ... || Chunk_{n-1} || Trailer
Header  = ASCII("RABET") || 0x00 0x03 0x00 || BE16(2) || ct_mlkem || ct_frodo || ct_x448 || BE64(P)
```

| Part | Size |
|---|---|
| Header | 23338 |
| `C` (key commitment) | 128 |
| Chunks | `P + 32n`, where `n = ceil(P / 65536)` |
| Trailer | 34491 = 8 + 32 + 4627 + 29792 + 32 |

`P` is the padded length. The total file length is therefore a function of
`P` alone:

```
FileLength(P) = 23338 + 128 + P + 32 * ceil(P / 65536) + 34491
```

### 6.2 Derived values

Given the three shared secrets `ss1, ss2, ss3`, the header `H`, and the
fingerprints `Fr` (recipient) and `Fs` (sender):

```
T      = DD(ASCII("rabet3/transcript"), H || Fr || Fs)
master = DK(LP(ss1) || LP(ss2) || LP(ss3), T, 64, ASCII("rabet3/master"))
Kc     = DK(master, "", 64, ASCII("rabet3/commitment"))
C      = DM(Kc, T)
Kb     = DK(master, "", 64, ASCII("rabet3/body"))
Kt     = DK(master, "", 64, ASCII("rabet3/trailer"))
```

The fingerprints are never written to the file. Each party supplies them from
keys it already holds, which is what binds the file to both identities
without revealing either.

### 6.3 Chunks

The padded plaintext `pad(M)` is split into `n` pieces of 65536 bytes, the
last possibly shorter (never empty).

```
AAD_i   = T || C || BE64(i) || (0x01 if i = n-1 else 0x00)
Chunk_i = Seal(Kb, i, piece_i, AAD_i)
```

### 6.4 Trailer and signatures

```
D  = DD(ASCII("rabet3/chunks"), Chunk_0 || ... || Chunk_{n-1})
ts = Unix time in seconds;  id = 32 random bytes
S  = DD(ASCII("rabet3/signed"), T || C || BE64(ts) || id || D)
σ1 = ML-DSA-87.Sign(sk_mldsa, S)          (4627 bytes)
σ2 = SLH-DSA-SHA2-256s.Sign(sk_slhdsa, S) (29792 bytes)
Trailer = Seal(Kt, 0, BE64(ts) || id || σ1 || σ2, T || C || ASCII("trailer"))
```

### 6.5 Seal

Inputs: message `M` (at most 2^40 bytes), recipient bundle `Br`, sender
identity secret (with its bundle `Bs`).

1. Validate `Br` (§5.1).
2. `P = padded_length(len(M))`.
3. Encapsulate to each of the recipient's three public keys, obtaining
   `(ct_k, ss_k)` for k = 1, 2, 3.
4. Build `H`; compute `T`, `master`, `C`, `Kb`, `Kt` (§6.2).
5. Emit `H || C`, then each `Chunk_i` while updating the digest `D`.
6. Sign and emit the trailer (§6.4).

Sealing needs `len(M)` before it starts, and is otherwise a single pass.

### 6.6 Open

Inputs: a seekable file, the recipient's identity secret (with `Br`), a
list of **expected** sender bundles (one or more), and optional freshness
rules and an optional maximum file size. Errors are of four kinds:
`Format`, `Open`, `Replay`, `Corrupt`. `Format` depends only on public data.
`Open` covers every failure in steps 2–4 and must be a single error,
indistinguishable in kind, message and (as far as practical) timing; see
§6.7. `Replay` and `Corrupt` are reachable only by files that an expected
sender really signed.

1. **Structure (public data only).** Read `H`. Require the magic, version and
   suite; require `P` canonical (§4.4) and `P <= padded_length(2^40)`;
   require the file length to equal `FileLength(P)`; if the caller set a
   maximum size, require the file length not to exceed it. Otherwise
   `Format`. If the list of expected senders is empty, `Open`.
2. **Key recovery.** Decapsulate the three ciphertexts; if any
   decapsulation fails, `Open` (this depends only on the public header).
   Compute `Fr = Fingerprint(Br)`. For **every** expected sender `Bs`, with
   no early exit, compute `T` with `Fs = Fingerprint(Bs)`, derive `master`
   and `C'`, and compare `C'` with `C` in constant time. Select, in constant
   time, the first candidate that matched; if none did, select the first
   candidate anyway and remember that nothing matched. Derive `T`, `Kb`,
   `Kt` for the selected candidate (inside the time slot of §6.7).
3. **Trailer.** Open it with `Kt`. If it fails, continue with
   `ts = 0`, `id = Z(32)` and all-zero signatures, and remember the failure.
4. **Signatures.** Read all chunks once, computing `D`; compute `S`; verify
   `σ1` and `σ2` under the selected `Bs`. `D` depends only on the file, so it
   may be computed before step 3. Only at the end of the time slot (§6.7), if no candidate matched,
   or the trailer failed, or either signature failed, return `Open`.
5. **Freshness.** Require `ts <= now + 300`. If the caller set a maximum age,
   require `now - ts <= max_age`. If the caller supplied a record of accepted
   ids, require `id` not in it. Otherwise `Replay`.
6. **Body.** Read the chunks again, opening each with `Kb` and `AAD_i` and
   recomputing `D`. The first 8 bytes of the result give `len(M)`; require
   `len(M) <= 2^40`, `padded_length(len(M)) = P`, and that all padding
   bytes are zero; otherwise
   `Corrupt`. Finally require the recomputed `D` to equal the one from step
   4; otherwise the file changed between the passes. (Without this check, a
   sender could swap in different chunks under the same `Kb` after the
   signatures were checked, and the recipient would receive content the
   sender never signed.)

An implementation must not present any plaintext as authentic until step 6
has completed for the whole file. Writing it to a staging location during
step 6 is permitted; publishing it before success is not.

### 6.7 What an outsider can learn from a rejection

Fingerprints are public. Anyone holding the recipient's and some sender's
bundles can therefore produce a file whose key commitment matches *if and
only if* the recipient lists that sender — they cannot sign it, but they can
get past step 2. If the recipient then behaved differently for "matched but
unsigned" than for "no match", an outsider could test, one candidate at a
time, whom the recipient accepts files from: the recipient's correspondents.
Timing carries the same signal, in two ways:

- The outsider writes the trailer, so they choose the signatures that are
  checked if the sender is listed. If not, zeros are checked. ML-DSA
  verification takes a time that depends on the signature.
- SLH-DSA verification takes a time that depends on the key and the message,
  even for zeros. All of that is public, so an outsider could predict it and
  recognise whose key was used when nobody matched: the first one listed.

Steps 2–4 are written to remove these signals:

- one error (`Open`) for all four cases: not for this key, no expected
  sender matched, damaged, forged;
- the same work in all of them: every candidate is derived, the trailer is
  decrypted (or not) once, the whole chunk region is hashed, and both
  signature checks run;
- the matching candidate is selected without branching on which one it is or
  indexing by it, so the time does not reveal the sender's position in the
  list;
- **a fixed time slot.** Everything after the candidates have been compared
  that depends on the selected one (deriving its keys, opening the trailer,
  both signature checks, and releasing their memory) runs in one block. Its
  result is held until 20 ms after the block began or, if it overran, until
  the next multiple of 20 ms. The wait must use the processor, not sleep.

"Both checks run" is not enough by itself: running both is not the same as
taking constant time, and verification is not constant-time in liboqs.

What remains: a machine so slow or busy that the block takes about 20 ms may
sometimes cross into the next slot, and how often it does could depend on the
sender. Someone sharing the processor may also learn from its caches or power
use what the elapsed time does not show. The number of expected senders is
not hidden.

The cost of a rejected file is therefore proportional to its *length*: one
pass of SHA3-512 and SHA-512 over it. A file that is short on the wire or on
disk but long in length — a sparse file — costs as much as a real one of that
length. Callers should cap the size they accept (the reference CLI defaults
to 64 GiB). Nothing is decrypted before both signatures verify.

## 7. Security rationale (informal)

**Why all three shared secrets go into the master secret.** HKDF-Extract
with a fixed salt, modelled as a random oracle, maps its input to an
unpredictable output as long as any part of the input is unpredictable. An
adversary who has broken two of the three KEMs knows two of the three
length-prefixed inputs but not the third. This is the concatenation combiner
used by hybrid TLS key exchange, applied twice with independent hash
families.

**Why `T` covers the ciphertexts.** A combiner that does not bind the KEM
ciphertexts can be secure as a KEM but broken inside a protocol: an attacker
who can produce a second ciphertext with the same shared secret could splice
it in. Hashing the full header into the key removes that possibility.

**Why the key commitment.** Neither AES-GCM nor ChaCha20-Poly1305 commits to
its key: one ciphertext can be made to open under two different keys. With
`C` checked before anything is decrypted, a file corresponds to exactly one
transcript, and so to one recipient, one sender and one set of keys.

This holds if either hash function resists collisions, because `T` and `C`
both join the two. `C` covers `T` directly and does not rely on `master`,
which is an XOR and gives no such guarantee. Joining two outputs keyed with
`master` itself would have been worse: if one hash leaked its key, the keys
of the body and trailer would go with it. With the separate `Kc`, such a leak
would let an outsider test guesses of who the sender is, but not read the
file or forge one.

**Why both fingerprints are in `T` but not in the file.** Opening against the
wrong recipient or the wrong expected sender derives a different master
secret and fails at the commitment check, so the identities are bound; and
since they are not on the wire, an observer cannot read them.

**Why the signatures are inside the encryption.** Signatures verify under a
public key; in the clear they would identify the sender to anyone holding a
list of candidate bundles. The cost is that a recipient must decapsulate
before verifying, so steps 2–3 run on unauthenticated input. ML-KEM and
FrodoKEM are IND-CCA2 with implicit rejection, which is the property that
makes this safe; X448 rejects small-order points.

**Why two signature schemes on different foundations.** ML-DSA rests on
module lattices (and SHAKE); SLH-DSA-SHA2 rests only on SHA-2. A forger must
break both.

**Why the signed digest covers `C`.** It ties the signatures to one master
secret, so a recipient cannot re-encrypt the same signatures over a different
body.

## 8. Implementation requirements

- Secret values (shared secrets, `master`, derived keys, secret keys,
  passphrases, decrypted Argon2 output) must be held in memory that is zeroed
  on release.
- Comparisons involving secret data must be constant time. No branch or
  memory index may depend on secret data in code written for Rabet; the
  primitives must come from implementations designed for constant-time
  execution.
- Implementations must not contain their own implementations of any
  algorithm in §3.
- Randomness comes only from the operating system's CSPRNG. A library that
  brings its own generator must be told to use the system's.
- The time to unlock a key file depends on the passphrase (UTF-8 and NFC
  processing, and Argon2id's data-dependent memory access). Someone who can
  time it can usually read the key file too, so this is accepted.
- Key files are created owner-only, never by opening an existing file, never
  through a symbolic link, and only in directories that the user (or root)
  owns and other users cannot write.
- A record of accepted message ids must be updated **before** the plaintext
  is released, and must stay locked from the check in step 5 until then. A
  crash in between then leaves the message recorded but undelivered (it
  cannot be replayed, and is lost) rather than delivered but unrecorded (it
  can be replayed).
- Stack and heap copies of secrets left by the compiler or by libraries are
  outside the program's control; implementations should keep secrets in
  heap buffers that are zeroed on release and may scrub the stack after use,
  but cannot guarantee that no copy survives.

## 9. Changes from Rabet 2

| Rabet 2 | Rabet 3 | Reason |
|---|---|---|
| Python | Rust core; Python only as an interoperability check | memory safety, zeroization, constant-time glue |
| Hand-written Keccak, KMAC256 | HKDF over SHA3-512 and SHA-512 from audited libraries | no hand-written primitives on the secret path |
| AES-256-GCM-SIV | AES-256-GCM | audited implementation; nonce reuse is structurally impossible |
| One-time-pad mode | removed | rollback/reuse break under backup restore; outside the one job |
| Configurable chunk size | fixed 64 KiB | one parameter fewer to validate |
| Signatures and metadata before the body | trailer after the body | single-pass sealing |
| Two private key files | one | simpler handling |
| 64-byte fingerprints | 128-byte | full collision resistance of both hash families |
