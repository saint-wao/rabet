# Independent review of Rabet 3 (December 2026)

A reviewer that had not written the code was given a separate copy of it,
the spec, the tests and the reference implementation. It was asked to break
the tool, and to report only problems it could reproduce. It is an AI
reviewer working inside the same project, **not** a professional human audit,
and it is no substitute for one.

## Result

It found nothing Critical or High. The reviewer confirmed these parts sound:

- Transcript binding and the key commitment.
- What the signatures cover: re-targeting, transplanting and recipient
  forgery all fail.
- Chunk ordering, truncation and duplication.
- The re-hash between the two passes.
- Length arithmetic.
- X448 low-order points.
- Nonce uniqueness.
- Key-file downgrade resistance.
- The `unsafe` FFI code.

It confirmed eleven problems. All are fixed. Each fix was checked by
re-running the reviewer's own reproduction against the fixed build; the
**After** column shows what that run printed.

| # | Severity | Problem | Fix | After |
|---|---|---|---|---|
| F1 | Medium | An outsider holding only public keys could learn whether you accept files from someone. A crafted file got "signature check failed" if they were on your list and "cannot open" if not. Timing showed the same thing: 23 s versus 0.01 s. | One error for every failure. Every rejected file gets the same work: all candidates derived, trailer, full hash, both signature checks. | Same message in all cases; 30.4 s versus 29.8 s. |
| F2 | Medium | Opening time revealed the sender's position in the `--from` list (3.6 ms at position 0, 9.1 ms at position 15). | Every candidate is derived with no early exit, and the match is selected in constant time. | 7.49 ms versus 7.47 ms. |
| F3 | Low | A crash between publishing the plaintext and recording it in the replay cache let the same file open again. | Record the id (and fsync) before publishing. | A crash leaves nothing published; the file opens exactly once. |
| F4 | Low | With `--force`, a replay-cache write error deleted the user's existing file. | Record before publishing; never delete the destination. | The existing file is intact. |
| F5 | Low | A replay cache in a shared sticky directory could be pre-created by another user, who could then wipe it or lock it forever. | The cache must be yours, mode 600, in a directory only you can write. The lock gives up after 30 s. | Refused. |
| F6 | Low | Key bytes and the passphrase were left in freed heap memory by buffer growth. | Allocate at full size up front; normalise into a pre-sized buffer. | No secret bytes found in freed memory. The one remaining match is public-key bytes that FrodoKEM stores inside its secret key. |
| F7 | Low | Copies of derived keys were left on the stack after `open`. | Keys live only in heap buffers; ciphers are built at the point of use; the stack is scrubbed after each seal and open. | 0 copies of any of 8 secret values. |
| F8 | Low | No Unicode version was fixed for passphrase normalisation, so some passphrases unlocked in one implementation and not the other. | The spec pins Unicode 16.0. New key files refuse code points above U+FFFF, where every observed difference lies. | Refused at keygen. |
| F9 | Low | Partly decrypted plaintext was left on disk under a hidden name if `open` was killed. | Write to an unnamed `O_TMPFILE` and link it into place only on success. | Nothing left after SIGTERM. |
| F10 | Low | Key files could be created in world-writable sticky directories, against the spec. | Key files and the cache only go in directories you own that no one else can write to. | Refused. |
| F11 | Info | A FIFO given as a key or input file hung the tool. | Open non-blocking, then require a regular file. | Refused immediately. |

### Spec ambiguities, all resolved in SPEC.md

| # | Ambiguity | Resolution |
|---|---|---|
| S1 | Which Unicode version | §5.4 |
| S2 | Early exit contradicted the no-secret-branch rule | §6.6 step 2 |
| S3 | Message-length cap missing from step 6 | §6.6 step 6 |
| S4 | When to record replay ids | §8 |
| S5 | Error classes visible to outsiders | §6.6, §6.7 |
| S6 | Passphrase-file format | README; both implementations now agree on `\r\n` |
| S7 | Weak key files loading silently | §5.4; the CLI now warns |

### Overclaims in the README and model, all corrected

- The test count.
- The scope of the NCC audit.
- The zeroization promise.
- The replay-protection wording.
- The cost bound for rejected files.
- The Tamarin model's adversary. Attacker-registered and mixed bundles are now
  modelled.

## Formal verification

The Tamarin model was then run. The user approved running the official
Tamarin 1.10.0 and Maude 3.5 releases. Tamarin falsified the first, name-level
statement of sender authentication: an unknown key-share in which Eve
publishes Bob's key as her own. No format change can prevent that, because
Rabet sends no names. The lemmas are now stated over keys, the name-level
limitation is recorded as its own lemma, and all five lemmas are proved. See
`formal/README.md`.

## Known residuals

- The time slot of SPEC §6.7 hides elapsed time, not cache or power use, and
  can leak a little on a machine where checking a trailer takes about 20 ms.
- Unlock time depends on the passphrase (SPEC §8).
- Memory is not locked, so secrets can be written to swap.
- Rejecting a file costs one hashing pass over its full length. A sparse file
  is cheap to store but expensive to reject. `--max-size` (default 64 GiB)
  bounds this.
- The HMAC states inside the HKDF library are not zeroed.
- Deleted plaintext is unlinked, not overwritten, on disk.

# Second audit (December 2026, version 3.0.0-alpha.1)

A second review followed the project's audit brief, in three reports. It was
again done by an AI, **not** by a human auditor. It found nothing Critical or
High. The findings were checked here before being fixed in 3.0.0-alpha.2, by
the same AI model that did the audit, so this is not an independent check.

| # | Severity | Problem | Fix | Checked by |
|---|---|---|---|---|
| M1 | Medium | Rejection time showed whether a chosen person was on the list of senders. Reproduced at 21 to 132 µs, depending on the signatures the attacker writes. | A fixed 20 ms time slot (SPEC §6.7). The audit's own patch was not used: by its own measurements it closed only part of the gap. | Same attack: within ±6 µs, \|t\| < 2 over 2,000 pairs. |
| M2 | Medium | **Found while checking M1, not in the audit.** If nobody matched, rejection time depended on the first listed sender's key, because SLH-DSA verification time is a repeatable function of public data (two independent halves of the measurements correlate at 0.995). | The same time slot. | Two unlisted senders: 34 to 92 µs apart before, within ±5 µs after. |
| L1 | Low | 37 characters up to U+FFFF normalise differently between Unicode versions. | Refuse what Unicode 13.0 leaves unassigned. No version pin is needed (SPEC §5.4). | 371,418 strings: Unicode 18 and 15.1 agree on all. |
| L2 | Low | The CI proof step passed when Tamarin had proved nothing. | `pipefail`, and every lemma must be reported as verified. | Fails on a cut-off run and on empty output. |
| L3 | Low | Core dumps were possible, and Argon2's working memory was not wiped. | Core dumps and debugger access are disabled; Rabet supplies and wipes the memory. | Words still non-zero when freed: 100% before, 0% after. |
| L4 | Low | A new replay cache could vanish in a power cut. | The directory is synced. | System-call trace. No power cut was simulated. |
| L5 | Low | The owner of a shared sticky directory could replace the output. | You or root must own the directory. | Test. |
| L6 | Low | Two ways to create an unprotected key by accident. | The options conflict; the Python helper needs `no_passphrase=True`. | Test, and by hand. |
| L7 | Low | Several guards could be removed without a test failing. | `tests/hardening.rs` and `tests/cli.rs`. | 11 planted bugs, all caught. |
| I1 | Info | A leftover lemma that Tamarin skipped. | Deleted. | All five lemmas proved again. |
| I2 | Info | liboqs took randomness from OpenSSL. The audit said Rabet's X448 keys did not, but they did too. | Both now use the operating system. liboqs's own "system" mode was tried and rejected: it read /dev/urandom through a buffer it does not wipe. | System-call trace. |
| I3 | Info | SPEC §1.1 called the length class confidential. | Corrected. | Reading. |
| I4 | Info | The matched sender was selected with a secret index. | Copied in constant time. | Reading and a unit test. |
| I5 | Info | `padme` overflowed on huge inputs that Rabet never uses. | Defined for every input. | Kani proof for all 64-bit inputs; the old code fails it. |
| I6 | Info | Unlock time depends on the passphrase. | Documented (SPEC §8). | Not measured here. |

The Kani proof also showed that a sentence in SPEC §4.4 was wrong for the
single largest length. The code was right; the sentence is corrected.

## Not taken from the audit

The audit includes Tamarin models that report sender and recipient anonymity
as verified. That result reproduces, but it is **not** claimed here. The
models leave out the key commitment, which is the part an outsider can test
against public fingerprints, and combining the two models gives a
falsification that the audit did not explain. Anonymity remains unproved.

# Changes in 3.0.0-alpha.3

These follow two suggestions in the second audit. Neither was a known break.
They were made and tested by the same AI model as the audit.

- **Key commitment (changes the file format).** The commitment was an XOR of
  two hash outputs, which does not guarantee collision resistance if one hash
  fails. It is now two HMACs joined end to end, over the transcript, under a
  key used for nothing else (SPEC §4.5, §6.2 and §7). The audit suggested
  joining the outputs directly. That was not done, because each half would
  then depend on the master secret through one hash alone. All five Tamarin
  lemmas were proved again on the updated model. The model treats hashes as
  perfect, so it does not test this argument, which needs a cryptographer's
  review.
- **Files sealed by alpha.2 or earlier must be opened with that version.**
  Rabet says so when given one. Keys and public bundles are unchanged.
- **Typed passphrases.** Rabet now reads them itself, into one buffer that
  never moves and is wiped. With every reallocation forced to move, alpha.2
  left 8 to 16 typed characters in freed memory; alpha.3 leaves none. This
  replaces the `rpassword` library.

# Changes in 3.0.0-alpha.4

| Severity | Problem | Fix | Checked by |
|---|---|---|---|
| Low | A typed or pasted passphrase over 1,024 bytes was refused, but the rest of it went to the next program reading the terminal, such as the shell. Introduced in alpha.3 with the new prompt. Reproduced, and found to be wider than reported: a paste of several lines leaked too, whatever its length. | Input is read and discarded until none has arrived for 100 ms, then flushed when the terminal is restored. Flushing alone was tried and was not enough: 4,096 bytes of a 20,000-byte paste still got through. | `a_paste_never_reaches_the_next_program` in `tests/cli.rs`, which fails on alpha.3 and on the flush-only version. |

What remains: input that arrives after a pause of more than 100 ms, for
example over a very slow connection, still goes to the next program.
