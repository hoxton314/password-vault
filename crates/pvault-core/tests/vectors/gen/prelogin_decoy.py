#!/usr/bin/env python3
"""Generates prelogin-decoy.json (crypto.md §2.4, TM-R1).

Independent of the Rust code under test: HMAC-SHA256 from Python's `hmac`/`hashlib`, NFC from
`unicodedata`, lower-casing from `str.lower`, the 29-byte `KdfParams` record packed with `struct` as
crypto.md §2.2 describes it. The construction, as written in crypto.md §2.4:

    u          = UTF-8(NFC(lower(NFC(username))))
    h          = HMAC-SHA256(decoy_secret, "pvault/v1/prelogin-decoy" 0x00 || u)
    account_id = h[0:16]
    kdf_params = 0x01 || u32 65536 || u32 3 || u32 1 || h[16:32]

All inputs are synthetic: secrets are SHA-256 of a fixed label; usernames are made up. Standard
library only. Run from this directory:

    python3 prelogin_decoy.py          # rewrites ../prelogin-decoy.json

Tested with Python 3.13.
"""

import hashlib
import hmac
import json
import os
import struct
import unicodedata

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")

TAG = b"pvault/v1/prelogin-decoy\x00"   # crypto.md §1.2
DEFAULT_M, DEFAULT_T = 65_536, 3        # crypto.md §2.2 OPEN-1 defaults (core DEFAULT_M_KIB/DEFAULT_T)


def synth(label, n=32):
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"pvault-test-vector/{label}/{i}".encode()).digest()
        i += 1
    return out[:n]


def normalize(username):
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", username).lower())


def decoy(secret, username):
    u = normalize(username).encode("utf-8")
    h = hmac.new(secret, TAG + u, hashlib.sha256).digest()
    account_id, salt = h[:16], h[16:]
    kdf = struct.pack(">BIII", 1, DEFAULT_M, DEFAULT_T, 1) + salt
    return u, h, account_id, salt, kdf


def vec(name, comment, secret, username):
    u, h, account_id, salt, kdf = decoy(secret, username)
    return {
        "name": name,
        "comment": comment,
        "inputs": {"decoy_secret": secret.hex(), "username": username},
        "expected": {
            "normalized": u.hex(),
            "hmac": h.hex(),
            "account_id": account_id.hex(),
            "salt": salt.hex(),
            "kdf_params": kdf.hex(),
        },
        "error": None,
    }


def main():
    a = synth("prelogin-decoy/secret-a")
    b = synth("prelogin-decoy/secret-b")
    vectors = [
        vec("plain", "lower-case ASCII username", a, "alice"),
        vec("upper-case", "lower-cased before the HMAC: same as 'alice.smith'", a, "Alice.Smith"),
        vec("lower-case-twin", "the normalised form of the previous vector", a, "alice.smith"),
        vec("other-secret", "same username, other decoy_secret", b, "alice"),
        vec("composed", "U+00EB, already NFC", a, "Zoë"),
        vec("decomposed", "e + U+0308: NFC makes it equal to 'composed'", a, "Zoë"),
        vec("max-length", "64 characters, every allowed punctuation", a,
            ("a.b_c-" * 11)[:62] + "z9"),
        vec("one-char-diff", "differs from 'plain' in the last byte", a, "alicf"),
    ]
    doc = {
        "construction": "prelogin-decoy",
        "spec": "crypto.md §2.4",
        "version": 1,
        "source": "gen/prelogin_decoy.py (Python hmac, hashlib, unicodedata)",
        "vectors": vectors,
    }
    with open(os.path.join(OUT, "prelogin-decoy.json"), "w", encoding="ascii") as f:
        json.dump(doc, f, indent=2, ensure_ascii=True)
        f.write("\n")


if __name__ == "__main__":
    main()
