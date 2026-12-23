#!/usr/bin/env python3
"""Add the vectors only a misbehaving party can make, using the reference
implementation, then check every vector in the manifest with it.

  craft_vectors.py VECTOR_DIR          add crafted cases (idempotent), then check
  craft_vectors.py VECTOR_DIR --check  only check
"""

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rabet3_ref as r  # noqa: E402


def crafted(d, man):
    alice = r.parse_keyfile(open(os.path.join(d, "alice.rkey"), "rb").read())
    bob = r.parse_keyfile(open(os.path.join(d, "bob.rkey"), "rb").read())
    bobpub, alicepub = bob["bundle"], alice["bundle"]
    now = man["now"]
    base = open(os.path.join(d, "valid-empty.rabet"), "rb").read()
    out = {}

    # Recipient re-encrypts a new body and reuses the sender's signatures.
    out["recipient-forgery.rabet"] = (r.forge(bob, alicepub, base, b"forged!"), "Open")

    # Sealed by Alice herself, but from too far in the future.
    out["future-timestamp.rabet"] = (r.seal(alice, bobpub, b"later", ts=now + man["max_skew"] + 1), "Replay")
    out["edge-of-skew.rabet"] = (r.seal(alice, bobpub, b"just in time", ts=now + man["max_skew"]), "ok")

    # Sealed by Alice, with a malformed but signed body.
    def malformed(prefix_len, pad_byte):
        orig = r.build_body

        def body(k, M, P):
            padded = r.be(prefix_len, 8) + M + bytes([pad_byte]) * (P - 8 - len(M))
            n = -(-P // r.CHUNK)
            return [r.cascade_seal(k["Kb"], i, padded[i * r.CHUNK:(i + 1) * r.CHUNK],
                                   r.chunk_aad(k, i, i == n - 1)) for i in range(n)]
        r.build_body = body
        try:
            return r.seal(alice, bobpub, b"hello", ts=now)
        finally:
            r.build_body = orig

    # An outsider with only public keys: encapsulates to Bob claiming to be
    # Alice, so the key commitment matches, but cannot sign. Must get the same
    # error as a file from an unexpected sender (SPEC §6.7).
    def outsider_unsigned():
        P = r.padded_length(5)
        with r.oqs.KeyEncapsulation(r.MLKEM) as kem:
            ct1, ss1 = kem.encap_secret(bobpub["mlkem"])
        with r.oqs.KeyEncapsulation(r.FRODO) as kem:
            ct2, ss2 = kem.encap_secret(bobpub["frodo"])
        e = r.X448PrivateKey.generate()
        ct3 = r.x448_raw_public(e)
        ss3 = e.exchange(r.X448PublicKey.from_public_bytes(bobpub["x448"]))
        header = b"RABET\x00\x03\x00" + r.be(r.FILE_SUITE, 2) + ct1 + ct2 + ct3 + r.be(P, 8)
        k = r.derive([ss1, ss2, ss3], header, bobpub["fp"], alicepub["fp"])
        chunks = r.build_body(k, b"hello", P)
        junk = bytes(r.SZ["mldsa_sig"] + r.SZ["slh_sig"])
        trailer = r.cascade_seal(k["Kt"], 0, r.be(now, 8) + bytes(32) + junk, k["T"] + k["C"] + b"trailer")
        return header + k["C"] + b"".join(chunks) + trailer

    out["outsider-unsigned.rabet"] = (outsider_unsigned(), "Open")

    out["nonzero-padding.rabet"] = (malformed(5, 1), "Corrupt")
    out["wrong-length-prefix.rabet"] = (malformed(5000, 0), "Corrupt")
    out["huge-length-prefix.rabet"] = (malformed(2**63, 0), "Corrupt")
    return out


def check(d, man):
    bob = r.parse_keyfile(open(os.path.join(d, man["recipient_key"]), "rb").read())
    failures = 0
    for case in man["cases"]:
        sender = r.parse_bundle(open(os.path.join(d, case["from"]), "rb").read())
        data = open(os.path.join(d, case["file"]), "rb").read()
        try:
            pt, _ = r.open_file(bob, sender, data, now=man["now"])
            got = "ok"
            if hashlib.sha256(pt).hexdigest() != case.get("plaintext_sha256"):
                got = "ok-but-wrong-plaintext"
        except r.Reject as e:
            got = str(e)
        if got != case["expect"]:
            failures += 1
            print(f"MISMATCH {case['file']}: expected {case['expect']}, got {got}")
    p = man["primitives"]
    assert r.dd(p["dd"]["label"].encode(), bytes.fromhex(p["dd"]["data"])).hex() == p["dd"]["out"]
    k = p["dk"]
    assert r.dk(bytes.fromhex(k["ikm"]), bytes.fromhex(k["info"]), k["len"], k["label"].encode()).hex() == k["out"]
    m = p["dm"]
    assert r.dm(bytes.fromhex(m["key"]), bytes.fromhex(m["data"])).hex() == m["out"]
    c = p["cascade"]
    assert r.cascade_seal(bytes.fromhex(c["key"]), c["index"], bytes.fromhex(c["plaintext"]),
                          bytes.fromhex(c["aad"])).hex() == c["ciphertext"]
    for n, pl in p["padded_length"]:
        assert r.padded_length(n) == pl
    print(f"reference implementation: {len(man['cases']) - failures}/{len(man['cases'])} cases as expected, primitives match")
    return failures


def main():
    d = sys.argv[1]
    path = os.path.join(d, "manifest.json")
    man = json.load(open(path))
    if "--check" not in sys.argv:
        names = {c["file"] for c in man["cases"]}
        for name, (data, expect) in crafted(d, man).items():
            with open(os.path.join(d, name), "wb") as f:
                f.write(data)
            entry = {"file": name, "from": "alice.rpub", "expect": expect, "crafted_by": "interop/craft_vectors.py"}
            if expect == "ok":
                pt, _ = r.open_file(r.parse_keyfile(open(os.path.join(d, "bob.rkey"), "rb").read()),
                                    r.parse_bundle(open(os.path.join(d, "alice.rpub"), "rb").read()),
                                    data, now=man["now"])
                entry.update(plaintext_sha256=hashlib.sha256(pt).hexdigest(), length=len(pt))
            man["cases"] = [c for c in man["cases"] if c["file"] != name] + [entry]
        with open(path, "w") as f:
            json.dump(man, f, indent=2)
            f.write("\n")
    return 1 if check(d, man) else 0


if __name__ == "__main__":
    sys.exit(main())
