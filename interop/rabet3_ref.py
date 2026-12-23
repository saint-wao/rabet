#!/usr/bin/env python3
"""An independent Rabet 3 implementation, written from SPEC.md alone.

It exists to check the specification, not to be used: it shares liboqs with
the Rust implementation, but everything else is separate — X448, AES-GCM and
ChaCha20-Poly1305 come from pyca/cryptography (OpenSSL), HKDF is written here
from RFC 5869 over Python's hashlib/hmac, and Argon2id comes from
pyca/cryptography. Reads whole files into memory.

Usage:
  rabet3_ref.py seal  KEYFILE RECIPIENT.rpub IN OUT  [--pass FILE]
  rabet3_ref.py open  KEYFILE SENDER.rpub   IN OUT  [--pass FILE]
  rabet3_ref.py forge KEYFILE SENDER.rpub   IN OUT  [--pass FILE]
      (as the recipient: rewrite the body and re-encrypt the original
       signatures, which a correct opener must reject)
"""

import hashlib
import hmac
import os
import struct
import sys
import time
import unicodedata

import oqs
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey, X448PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

# ---------------------------------------------------------------- §3 sizes
MLKEM, FRODO = "ML-KEM-1024", "FrodoKEM-1344-SHAKE"
MLDSA, SLHDSA = "ML-DSA-87", "SLH_DSA_PURE_SHA2_256S"
SZ = dict(mlkem_pk=1568, mlkem_sk=3168, mlkem_ct=1568,
          frodo_pk=21520, frodo_sk=43088, frodo_ct=21696,
          x448=56, mldsa_pk=2592, mldsa_sk=4896, mldsa_sig=4627,
          slh_pk=64, slh_sk=128, slh_sig=29792)
CHUNK = 65536


class Reject(Exception):
    pass


# ---------------------------------------------------------------- §2, §4

def be(n, width):
    return n.to_bytes(width, "big")


def lp(x):
    return be(len(x), 4) + x


def dd(label, data):
    m = lp(label) + data
    return hashlib.sha3_512(m).digest() + hashlib.sha512(m).digest()


def hkdf(hashname, ikm, info, length):
    salt = bytes(64)
    prk = hmac.new(salt, ikm, hashname).digest()
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]), hashname).digest()
        out += block
        i += 1
    return out[:length]


def dk(ikm, info, length, label):
    i = lp(label) + lp(info) + be(length, 2)
    a = hkdf("sha3_512", ikm, i, length)
    b = hkdf("sha512", ikm, i, length)
    return bytes(x ^ y for x, y in zip(a, b))


def dm(key, data):
    return hmac.new(key, data, "sha3_512").digest() + hmac.new(key, data, "sha512").digest()


def nonce(i):
    return bytes(4) + be(i, 8)


def cascade_seal(key, i, pt, aad):
    mid = AESGCM(key[:32]).encrypt(nonce(i), pt, aad)
    return ChaCha20Poly1305(key[32:]).encrypt(nonce(i), mid, aad)


def cascade_open(key, i, ct, aad):
    try:
        mid = ChaCha20Poly1305(key[32:]).decrypt(nonce(i), ct, aad)
        return AESGCM(key[:32]).decrypt(nonce(i), mid, aad)
    except Exception:
        return None


def padme(L):
    if L < 2:
        return L
    E = L.bit_length() - 1
    S = E.bit_length()  # floor(log2(E)) + 1
    mask = (1 << (E - S)) - 1
    return (L + mask) & ~mask


def padded_length(n):
    assert n <= 1 << 40
    return max(4096, padme(8 + n))


def canonical(P):
    return 4096 <= P <= padded_length(1 << 40) and padme(P) == P


# ---------------------------------------------------------------- §5

def split(data, fields):
    out, at = {}, 0
    for name, size in fields:
        out[name] = data[at:at + size]
        at += size
    assert at == len(data), (at, len(data))
    return out


BUNDLE_FIELDS = [("magic", 8), ("suite", 2), ("mlkem", SZ["mlkem_pk"]), ("frodo", SZ["frodo_pk"]),
                 ("x448", SZ["x448"]), ("mldsa", SZ["mldsa_pk"]), ("slhdsa", SZ["slh_pk"])]
BUNDLE_LEN = sum(s for _, s in BUNDLE_FIELDS)
SECRET_FIELDS = [("magic", 8), ("suite", 2), ("mlkem", SZ["mlkem_sk"]), ("frodo", SZ["frodo_sk"]),
                 ("x448", SZ["x448"]), ("mldsa", SZ["mldsa_sk"]), ("slhdsa", SZ["slh_sk"]),
                 ("bundle", BUNDLE_LEN)]


def parse_bundle(raw):
    if len(raw) != BUNDLE_LEN:
        raise Reject("bundle length")
    b = split(raw, BUNDLE_FIELDS)
    if b["magic"] != b"RABET3PK" or b["suite"] != be(1, 2):
        raise Reject("bundle magic")
    b["raw"] = raw
    b["fp"] = dd(b"rabet3/fingerprint", raw)
    return b


def parse_keyfile(raw, passphrase=None):
    if raw[:8] != b"RABET3KF":
        raise Reject("keyfile magic")
    if raw[8] == 0:
        secret = raw[9:]
    elif raw[8] == 1:
        m, t, p = struct.unpack(">III", raw[9:21])
        if not (1 <= p <= 64 and 1 <= t <= 64 and 8 * p <= m <= 8 * 1024 * 1024):
            raise Reject("keyfile cost beyond caps")
        salt = raw[21:53]
        if passphrase is None:
            raise Reject("needs passphrase")
        pw = unicodedata.normalize("NFC", passphrase).encode()
        s = Argon2id(salt=salt, length=64, iterations=t, lanes=p, memory_cost=m).derive(pw)
        secret = cascade_open(dk(s, b"", 64, b"rabet3/keyfile"), 0, raw[53:], raw[:53])
        if secret is None:
            raise Reject("passphrase")
    else:
        raise Reject("keyfile mode")
    sk = split(secret, SECRET_FIELDS)
    if sk["magic"] != b"RABET3SK":
        raise Reject("secret magic")
    sk["bundle"] = parse_bundle(sk["bundle"])
    return sk


# ---------------------------------------------------------------- §6

COMMIT_LEN = 128
FILE_SUITE = 2
HEADER_LEN = 8 + 2 + SZ["mlkem_ct"] + SZ["frodo_ct"] + SZ["x448"] + 8
TRAILER_LEN = 8 + 32 + SZ["mldsa_sig"] + SZ["slh_sig"] + 32


def file_length(P):
    return HEADER_LEN + COMMIT_LEN + P + 32 * -(-P // CHUNK) + TRAILER_LEN


def derive(ss, header, fr, fs):
    T = dd(b"rabet3/transcript", header + fr + fs)
    master = dk(b"".join(lp(s) for s in ss), T, 64, b"rabet3/master")
    return dict(T=T,
                C=dm(dk(master, b"", 64, b"rabet3/commitment"), T),
                Kb=dk(master, b"", 64, b"rabet3/body"),
                Kt=dk(master, b"", 64, b"rabet3/trailer"))


def chunk_aad(k, i, last):
    return k["T"] + k["C"] + be(i, 8) + (b"\x01" if last else b"\x00")


def signed_digest(k, ts, mid, D):
    return dd(b"rabet3/signed", k["T"] + k["C"] + be(ts, 8) + mid + D)


def x448_raw_public(priv):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def build_body(k, M, P):
    padded = be(len(M), 8) + M + bytes(P - 8 - len(M))
    n = -(-P // CHUNK)
    return [cascade_seal(k["Kb"], i, padded[i * CHUNK:(i + 1) * CHUNK], chunk_aad(k, i, i == n - 1))
            for i in range(n)]


def seal(sender, recipient, M, ts=None):
    ts = int(time.time()) if ts is None else ts
    P = padded_length(len(M))
    with oqs.KeyEncapsulation(MLKEM) as kem:
        ct1, ss1 = kem.encap_secret(recipient["mlkem"])
    with oqs.KeyEncapsulation(FRODO) as kem:
        ct2, ss2 = kem.encap_secret(recipient["frodo"])
    e = X448PrivateKey.generate()
    ct3 = x448_raw_public(e)
    ss3 = e.exchange(X448PublicKey.from_public_bytes(recipient["x448"]))
    header = b"RABET\x00\x03\x00" + be(FILE_SUITE, 2) + ct1 + ct2 + ct3 + be(P, 8)
    k = derive([ss1, ss2, ss3], header, recipient["fp"], sender["bundle"]["fp"])
    chunks = build_body(k, M, P)
    D = dd(b"rabet3/chunks", b"".join(chunks))
    mid = os.urandom(32)
    S = signed_digest(k, ts, mid, D)
    with oqs.Signature(MLDSA, sender["mldsa"]) as s:
        sig1 = s.sign(S)
    with oqs.Signature(SLHDSA, sender["slhdsa"]) as s:
        sig2 = s.sign(S)
    trailer = cascade_seal(k["Kt"], 0, be(ts, 8) + mid + sig1 + sig2, k["T"] + k["C"] + b"trailer")
    out = header + k["C"] + b"".join(chunks) + trailer
    assert len(out) == file_length(P)
    return out


def recover(recipient, sender_bundle, data):
    """Steps 1-3 of §6.6. Returns (keys, P, header, ts, id, sig1, sig2, chunks)."""
    if len(data) < HEADER_LEN + COMMIT_LEN + TRAILER_LEN:
        raise Reject("Format")
    header = data[:HEADER_LEN]
    if header[:8] != b"RABET\x00\x03\x00" or header[8:10] != be(FILE_SUITE, 2):
        raise Reject("Format")
    P = int.from_bytes(header[-8:], "big")
    if not canonical(P) or file_length(P) != len(data):
        raise Reject("Format")
    o = 10
    ct1 = header[o:o + SZ["mlkem_ct"]]; o += SZ["mlkem_ct"]
    ct2 = header[o:o + SZ["frodo_ct"]]; o += SZ["frodo_ct"]
    ct3 = header[o:o + SZ["x448"]]
    with oqs.KeyEncapsulation(MLKEM, recipient["mlkem"]) as kem:
        ss1 = kem.decap_secret(ct1)
    with oqs.KeyEncapsulation(FRODO, recipient["frodo"]) as kem:
        ss2 = kem.decap_secret(ct2)
    try:
        ss3 = X448PrivateKey.from_private_bytes(recipient["x448"]).exchange(
            X448PublicKey.from_public_bytes(ct3))
    except Exception:
        raise Reject("Open")
    k = derive([ss1, ss2, ss3], header, recipient["bundle"]["fp"], sender_bundle["fp"])
    if not hmac.compare_digest(k["C"], data[HEADER_LEN:HEADER_LEN + COMMIT_LEN]):
        raise Reject("Open")
    plain = cascade_open(k["Kt"], 0, data[-TRAILER_LEN:], k["T"] + k["C"] + b"trailer")
    if plain is None:
        raise Reject("Open")
    ts, mid = int.from_bytes(plain[:8], "big"), plain[8:40]
    sig1, sig2 = plain[40:40 + SZ["mldsa_sig"]], plain[40 + SZ["mldsa_sig"]:]
    body = data[HEADER_LEN + COMMIT_LEN:-TRAILER_LEN]
    n = -(-P // CHUNK)
    chunks, at = [], 0
    for i in range(n):
        size = min(CHUNK, P - i * CHUNK) + 32
        chunks.append(body[at:at + size])
        at += size
    return k, P, header, ts, mid, sig1, sig2, chunks


def open_file(recipient, sender_bundle, data, now=None):
    now = int(time.time()) if now is None else now
    k, P, header, ts, mid, sig1, sig2, chunks = recover(recipient, sender_bundle, data)
    S = signed_digest(k, ts, mid, dd(b"rabet3/chunks", b"".join(chunks)))
    with oqs.Signature(MLDSA) as s:
        ok1 = s.verify(S, sig1, sender_bundle["mldsa"])
    with oqs.Signature(SLHDSA) as s:
        ok2 = s.verify(S, sig2, sender_bundle["slhdsa"])
    if not (ok1 and ok2):
        raise Reject("Open")
    if ts > now + 300:
        raise Reject("Replay")
    pieces = []
    for i, c in enumerate(chunks):
        p = cascade_open(k["Kb"], i, c, chunk_aad(k, i, i == len(chunks) - 1))
        if p is None:
            raise Reject("Corrupt")
        pieces.append(p)
    padded = b"".join(pieces)
    L = int.from_bytes(padded[:8], "big")
    if L > 1 << 40 or padded_length(L) != P or any(padded[8 + L:]):
        raise Reject("Corrupt")
    return padded[8:8 + L], ts


def forge(recipient, sender_bundle, data, new_message):
    """What a dishonest recipient can do with the master secret: build a new
    body of the same padded length and re-use the sender's signatures."""
    k, P, header, ts, mid, sig1, sig2, _ = recover(recipient, sender_bundle, data)
    assert padded_length(len(new_message)) == P
    chunks = build_body(k, new_message, P)
    trailer = cascade_seal(k["Kt"], 0, be(ts, 8) + mid + sig1 + sig2, k["T"] + k["C"] + b"trailer")
    return header + k["C"] + b"".join(chunks) + trailer


def main(argv):
    if len(argv) < 6:
        print(__doc__)
        return 2
    cmd, keyfile, pub, src, dst = argv[1:6]
    passphrase = None
    if "--pass" in argv:
        line = open(argv[argv.index("--pass") + 1], encoding="utf-8", newline="").read().split("\n")[0]
        passphrase = line[:-1] if line.endswith("\r") else line
    me = parse_keyfile(open(keyfile, "rb").read(), passphrase)
    other = parse_bundle(open(pub, "rb").read())
    data = open(src, "rb").read()
    try:
        if cmd == "seal":
            out = seal(me, other, data)
        elif cmd == "open":
            out, _ = open_file(me, other, data)
        elif cmd == "forge":
            out = forge(me, other, data, b"FORGED " + data[:0])
        else:
            print(__doc__)
            return 2
    except Reject as r:
        print(f"rejected: {r}", file=sys.stderr)
        return 1
    with open(dst, "xb") as f:
        f.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
