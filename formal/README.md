# Formal model

`rabet3.spthy` is a symbolic (Dolev-Yao) model of Rabet 3 for the
[Tamarin prover](https://tamarin-prover.com).

**Status: machine-checked.** Every lemma is proved by Tamarin 1.10.0 with
Maude 3.5, in about 3.5 minutes on two cores. The output is in
`proof-summary.txt`. To reproduce:

```
tamarin-prover --derivcheck-timeout=0 --auto-sources --prove formal/rabet3.spthy
```

## What is proved

The attacker controls the network and can reveal any long-term key of any
honest party, each key on its own. It can also register identities with any
bundle it likes, including bundles that copy or mix honest parties' public
keys.

| Lemma | Result | Meaning |
|---|---|---|
| `executable` | verified | The honest protocol can run to completion (sanity check). |
| `secrecy_unless_all_three_kems_fall` | verified | The message stays secret unless the recipient's ML-KEM, FrodoKEM **and** X448 keys have all leaked. |
| `authentication_by_mldsa_alone` | verified | An accepted file whose sender bundle holds honest A's ML-DSA key was produced by a Seal with exactly that sender bundle, for exactly this recipient bundle, with this content, unless A's ML-DSA key leaked. Holds when every SLH-DSA key, every recipient key, and every third-party key is compromised. |
| `authentication_by_slhdsa_alone` | verified | The same, with the SLH-DSA key alone. Together the two say a forger must break both schemes. |
| `unknown_key_share_at_name_level` | verified (trace exists) | The limitation below. |

## What Tamarin found

The first version of the model stated sender authentication over *names*:
"if R accepts a file as from S, S sealed it **for R**". Tamarin **falsified**
that statement and produced the attack trace.

1. Eve publishes Bob's exact public bundle as her own.
2. Alice, believing it is Eve's, seals a file "to Eve".
3. Bob opens it and correctly sees a genuine file from Alice, sealed for his
   key.

Alice meant it for Eve, so the name-level claim fails. No key leaked, and
Eve cannot read the file.

This is a classic unknown key-share, and no change to the file format can
prevent it. Rabet never sends names, only keys, so nothing in a file can stop
a person from claiming someone else's key. The defence is outside the
protocol: compare fingerprints with the person they belong to.

The lemmas are therefore stated over keys, the level at which Rabet works,
and the limitation is recorded as its own lemma rather than hidden.

## Checking that the proofs are not vacuous

Two deliberately broken versions of the model were run:

| Mutant | Expected | Result |
|---|---|---|
| Master secret built from two KEMs instead of three | secrecy fails | falsified, attack trace found |
| Opener skips both signature checks | authentication fails | falsified, attack trace found |
| Opener skips only the SLH-DSA check | SLH-DSA-alone authentication fails | **inconclusive**: no result after 28 minutes, killed for lack of memory |

The third mutant needs Tamarin to discover an attack that combines a revealed
ML-DSA key with a forged ML-DSA signature. Its automatic search did not reach
that attack within the time and memory available, and a directed
exists-trace query also ran out of time. That is a limit of the search, not
evidence either way. The first two mutants show the secrecy and
authentication proofs depend on the parts of the protocol they should.

## Limits

A symbolic model assumes the cryptography is perfect and asks only whether
the *composition* is right. It says nothing about:

- whether the hash-based combiner is computationally sound (SPEC §7 gives the
  informal random-oracle argument);
- anonymity of sender or recipient, which would need an observational
  equivalence model;
- choosing among several expected senders, and error behaviour; these are
  handled in SPEC §6.7 and tested, not modelled;
- chunking, padding, freshness, replay protection, and length checks, which
  are covered by tests and fuzzing instead;
- implementation bugs, side channels, or the primitives themselves.
