# Rabet 3

Rabet encrypts a file to one person, signs it as you, and hides who either of
you is from anyone else who sees the file. It combines three key-exchange
algorithms from unrelated mathematical families and two signature schemes,
so the file stays confidential if any one of the three holds, and stays
authentic if either signature holds.

> **Status: experimental, not audited.** No one outside this project has
> reviewed the design or the code. The format may still change. Do not use
> it to protect anything that matters until it has had an external audit and
> time in the open. If you want something you can rely on today, use
> [age](https://age-encryption.org) (which has a post-quantum hybrid
> recipient type) plus a separate signature.

Rabet makes **no claim to be unbreakable.** Earlier versions included a
one-time-pad mode and made that claim. It was removed in version 3: a pad
restored from a backup reuses key material, which breaks the claim the
moment it happens.

## What it protects

| If an attacker... | ...then |
|---|---|
| sees the file | learns its approximate size (Padmé: within ~12%, minimum 4 KiB) and that Rabet was used. Not the sender, the recipient, the time, or the content. |
| breaks any two of ML-KEM-1024, FrodoKEM-1344 and X448, including with a quantum computer | still cannot read the file. |
| breaks one of ML-DSA-87 and SLH-DSA-SHA2-256s | still cannot forge a file from you. |
| is the recipient | can read the file and prove to others that you sent it. Rabet is **not deniable**. |
| steals the recipient's secret key later | can read every file ever sent to that key. There is **no forward secrecy**. |
| replays an old file | is refused if the recipient uses `--replay-cache`; `--max-age` limits how old a replayed file can be. |
| crafts files to probe whom you accept files from | gets the same error, after the same time slot, whether or not they guessed right (SPEC §6.7 lists what remains). |
| publishes someone else's public key as their own | can trick a sender into sealing for that key's real owner, who then reads a genuine message not meant for them. The attacker still cannot read it. Rabet authenticates **keys, not names**: compare fingerprints with the person they belong to. Tamarin found this; see formal/README.md. |

It does not protect against malware on either computer, does not hide that
you use Rabet, and does not support more than one recipient per file.

## The construction, in one paragraph

The sender encapsulates to the recipient's ML-KEM-1024, FrodoKEM-1344-SHAKE
and X448 keys. All three shared secrets go through HKDF over both SHA3-512 and
SHA-512, together with a hash of the whole header and both parties'
fingerprints (which are never written to the file). That yields a 64-byte key
commitment and independent keys for the body and the trailer. The body is
padded, cut into 64 KiB chunks, and encrypted with AES-256-GCM inside
ChaCha20-Poly1305. The trailer holds the timestamp, a random message id, and
an ML-DSA-87 signature and an SLH-DSA-SHA2-256s signature over all of it, and
is encrypted too. The recipient checks the commitment, then both signatures,
and only then decrypts. [SPEC.md](SPEC.md) has every byte.

## Use

```sh
rabet keygen alice                    # alice.rkey (secret) + alice.rpub (public)
rabet fingerprint bob.rpub            # compare this with Bob in person
rabet seal --to bob.rpub --key alice.rkey report.pdf        # -> report.pdf.rabet
rabet open --key bob.rkey --from alice.rpub report.pdf.rabet  # -> report.pdf
```

- `keygen` asks for a passphrase and protects the key with Argon2id at 2 GiB
  of memory (RFC 9106's first recommendation). `--moderate` uses 64 MiB and 3
  passes (its second). `--no-passphrase` stores the key unprotected.
- `open` needs to know who you expect the file from; that is what keeps the
  sender's identity out of the file. Give `--from` several times to accept
  any of several senders.
- `--max-age SECONDS` rejects old files. `--replay-cache PATH` records each
  file it accepts and refuses any file seen before. The cache must be yours,
  mode 600, in a directory only you can write. A file is recorded *before*
  its plaintext is released, so a crash can lose a message but can never let
  one through twice.
- `--max-size` (default 64G) refuses larger files before any cryptography.
  Every rejected file costs one hashing pass over its full length, whether or
  not it is from someone you expect (see SPEC §6.7). Lower it if you open
  files from untrusted places.
- Every rejection says the same thing: *not for this key, not from any of the
  given senders, damaged, or forged*. That is deliberate.
- Output never overwrites an existing file without `--force`. Plaintext is
  written to an unnamed file (`O_TMPFILE`) and only linked into place once
  every check has passed, so an interrupted open leaves nothing named behind.
  This requires Linux.
- Passphrases are normalised (Unicode NFC). New key files refuse emoji and
  characters newer than Unicode 13.0, because other systems may normalise
  them differently.
- With `--passphrase-file`, the passphrase is the file's first line, without
  its `\n` or `\r\n`.

Overhead is about 58 KB per file plus padding. Sealing takes about a second,
mostly for the SLH-DSA signature; opening a 5 MB file takes about 0.2 s.

## Building

Requirements: Linux, Rust 1.97 (pinned in `rust-toolchain.toml`), liboqs
0.17.0 or later built as a shared library, OpenSSL 3 headers, and libclang.

```sh
git clone --branch 0.17.0 https://github.com/open-quantum-safe/liboqs
cmake -S liboqs -B liboqs/build -DBUILD_SHARED_LIBS=ON -DCMAKE_INSTALL_PREFIX=$HOME/.local/liboqs
cmake --build liboqs/build --target install
export PKG_CONFIG_PATH=$HOME/.local/liboqs/lib/pkgconfig
cargo build --release --locked
```

Rabet binds to the installed liboqs with bindgen rather than through the
`oqs-sys` crate, because `oqs-sys` compiles a bundled copy of liboqs 0.13,
which lacks the FIPS 205 SLH-DSA parameter sets. On start, Rabet checks every
algorithm size against the format and refuses a liboqs that differs.

**Reproducibility.** `Cargo.lock` pins every Rust dependency; build with
`--locked`. The release profile uses one codegen unit and LTO. Bit-for-bit
reproducible binaries also need the same liboqs build, OpenSSL and system
linker, and a fixed `SOURCE_DATE_EPOCH` and build path
(`--remap-path-prefix`). Those have not been verified, and release signing is
not set up.

## Where the cryptography comes from

Rabet implements no primitive itself.

| Primitive | Source | Review status |
|---|---|---|
| ML-KEM-1024, FrodoKEM-1344-SHAKE, ML-DSA-87, SLH-DSA-SHA2-256s | liboqs 0.17 | liboqs is research-grade by its own description; ML-KEM and ML-DSA come from PQ Code Package / PQClean |
| X448 | OpenSSL 3 | widely deployed |
| AES-256-GCM, ChaCha20-Poly1305 | RustCrypto `aes-gcm` 0.11, `chacha20poly1305` 0.11 | NCC Group audited the 2020 versions; the releases used here sit on a since-rewritten stack and are not covered by that audit |
| SHA-2, SHA-3, HKDF, Argon2id | RustCrypto | widely used; not all separately audited |

Secret keys, shared secrets, derived keys and passphrases are held in heap
buffers that are zeroed when released, and are allocated at full size so
that growth leaves no stray copies. Cipher key schedules are zeroed when
dropped, and the stack is scrubbed after each seal and open. That is best
effort, not a guarantee: the HMAC states inside HKDF are not zeroed, and
neither Rust nor the libraries promise that no copy survives. The checks
behind these statements are in REVIEW.md. Comparisons of secret data are
constant time. The only `unsafe` Rust is the liboqs binding (`src/oqs.rs`)
and a few libc calls in the command-line tool (`geteuid`, `flock`,
`linkat`, `prctl` and `setrlimit`, and for the passphrase prompt `tcgetattr`,
`tcsetattr`, `poll` and `raise`). The tool disables core dumps when it starts.
Memory is not locked, so secrets can still reach swap.

## How it has been tested

- **49 Rust tests**, covering:
  - Round trips across padding and chunk boundaries.
  - Every region of the file tampered with, each mapped to its expected error.
  - The size limit.
  - Passphrases that are not portable across Unicode versions.
  - Wrong recipient or sender.
  - Low-order X448 points.
  - Hostile public keys, for encryption and for signature checks.
  - Non-canonical lengths.
  - Signature transplanting.
  - Freshness rules.
  - A file that changes between the two reading passes.
  - Key-file tampering, cost downgrades and Unicode passphrases.
  - The command-line program: limits, replay, permissions and overwriting.
  - Typing and editing a passphrase.
  - Guards that could once be removed without any test noticing.
- **Mutation testing** on stable Rust: 30,000 damaged files and 30,000
  damaged keys. None opened, none panicked, and no rejected file produced
  output.
- **An independent implementation.** `interop/rabet3_ref.py` was written
  from SPEC.md alone. It shares only liboqs with the Rust code; its HKDF,
  AEADs and X448 come from different code. It and the Rust tool open each
  other's files at seven sizes. Both reject a forgery made by the recipient,
  who knows every key except the sender's signing keys.
- **Published vectors** in `vectors/`: keys, valid files, and 18 invalid
  files, each with its expected error class. Some can only be made by a
  misbehaving party:
  - Non-zero padding, a lying length prefix, or a future timestamp, from a
    sender.
  - A forgery by the recipient.
  - A file crafted by an outsider who holds only public keys.

  Both implementations agree on all 23 vectors.
- **Fuzzing.** `fuzz/` holds four cargo-fuzz targets, with seeds in
  `fuzz/corpus/` and dependencies pinned in `fuzz/Cargo.lock`. Each ran
  for 10 minutes on alpha.3, on rustc 1.103.0-nightly (2026-12-20) with
  liboqs 0.17.0, after earlier runs on alpha.1 and alpha.2. The
  alpha.3 figures:

  | Target | Input | Executions | Edge coverage |
  |---|---|---|---|
  | `open` | a valid file, overwritten, truncated or inserted into, with or without its length field corrected | 86,323 | 1,491 |
  | `signed` | files with valid signatures but malformed contents, timestamps or chunks | 665 | 1,828 |
  | `parse` | public keys and unprotected key files | 460,252 | 357 |
  | `keyfile` | passphrase-protected key files, at a low Argon2id cost | 156,653 | 2,230 |

  Nothing crashed, and nothing was accepted that should have been rejected.
  `signed` is slow because every input needs an SLH-DSA signature. Both the
  Rust code and liboqs were built with AddressSanitizer. It cannot see inside
  liboqs's ML-KEM assembly, so the inputs kept from the alpha.1 runs were also
  replayed against a pure-C build. Fuzzing builds skip the time slot of SPEC
  §6.7, for speed. This is a smoke test, not proof of robustness.
  CI (`.github/workflows/ci.yml`) runs each target for 10 minutes on every
  push, and first passed on GitHub on 23 December 2026.
- **Formal model, machine-checked.** `formal/rabet3.spthy` is a Tamarin model,
  and all its lemmas are proved by Tamarin 1.10.0 with Maude 3.5:
  - The message stays secret unless all three of the recipient's KEM keys
    leak.
  - Either signature key alone is enough to authenticate the sender, even
    when the attacker controls every other key and can register bundles that
    copy or mix honest keys.

  Deliberately broken versions of the model are caught, which shows the
  proofs are not vacuous. The model is symbolic, so it assumes perfect
  primitives. See [formal/README.md](formal/README.md).

- **Rejection timing.** An outsider's file was opened 2,000 times with the
  probed sender listed and 2,000 times without, for three kinds of forged
  signature. On alpha.1 the times differed by 21 to 122 µs. On alpha.2 they
  agreed within 6 µs. On alpha.3, over 1,500 pairs, they agree within 7 µs;
  with the time slot switched off they differ by up to 134 µs, which shows the test
  can see the leak. A few µs is the noise of the shared virtual machine used.
  This has not been repeated on quiet hardware or other processors.
- **Padding proved for every input** with Kani: `src/pad.rs` cannot panic or
  overflow for any 64-bit length.
- **An independent adversarial review** of a separate copy of the code,
  by a reviewer that did not write it. It found no Critical or High issues
  and 11 Medium and Low ones, two of them anonymity leaks. All are fixed, and
  each fix was checked by re-running the reviewer's own attack scripts. See
  [REVIEW.md](REVIEW.md). This was an AI reviewer, not a human audit.
- **A second audit, also by an AI**, of alpha.1. It found one Medium timing
  leak and seven Low issues; checking it turned up a second Medium leak. All
  are fixed in alpha.2. See [REVIEW.md](REVIEW.md).

## What would make it trustworthy

These are things this project cannot do for itself:

1. An external audit of SPEC.md and the code, paid for and published.
2. An anonymity model (observational equivalence); the existing model covers
   secrecy and authentication only.
3. A reviewed computational proof of the combiner.
4. Years in the open with people trying to break it.

## Changes from Rabet 2

The one-time-pad mode is removed, along with the claim to be unbreakable. The
implementation moved from Python to Rust, and the hand-written Keccak/KMAC
was replaced by HKDF from audited libraries. AES-GCM-SIV became AES-GCM;
nonces cannot repeat because every key is fresh per file. The metadata moved
to a trailer so that sealing streams. Fingerprints grew to 128 bytes, the
chunk size is now fixed, and identities are a single key file. The full table
is in SPEC.md §9.

## License

Copyright 2026 Michael Dennis Odour and the Rabet contributors.

MIT ([LICENSE-MIT](LICENSE-MIT)) or Apache-2.0
([LICENSE-APACHE](LICENSE-APACHE)), at your option.

To report a weakness, see [SECURITY.md](SECURITY.md). Changes are listed in
[CHANGELOG.md](CHANGELOG.md).
