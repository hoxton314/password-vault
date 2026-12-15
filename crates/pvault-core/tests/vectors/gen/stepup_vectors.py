#!/usr/bin/env python3
"""Generator for tests/vectors/stepup.json (crypto.md §8.2: the derived step-up challenge and the
check another device runs on a step-up assertion; IP-4, orchestrator decision 2026-11-25).

Independent of the Rust code under test: the layout is re-implemented from the spec text
  challenge = SHA-256("pvault/v1/stepup-challenge"\\0 || nonce (32) || purpose name (u32 BE len ||
              UTF-8) || target (u32 BE len || bytes) || account_id (16) || device_id (16))
with hashlib, and the assertion is signed with pyca/cryptography (ECDSA P-256, SHA-256, DER).
ECDSA here uses a random k, so a rerun changes the signatures (and nothing else); every stored
signature verifies. All keys, ids and data are synthetic. Run from anywhere:

    python3 -I crates/pvault-core/tests/vectors/gen/stepup_vectors.py

It rewrites ../stepup.json.
"""

import base64
import hashlib
import json
import pathlib
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE.parent / "stepup.json"
TAG = b"pvault/v1/stepup-challenge\x00"
RP_ID = "vault.example.com"


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def var(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def challenge(nonce, purpose, target, account, device):
    return hashlib.sha256(TAG + nonce + var(purpose.encode()) + var(target) + account + device).digest()


KEY = ec.derive_private_key(0x1F2E3D4C5B6A79881F2E3D4C5B6A79881F2E3D4C5B6A79881F2E3D4C5B6A7988, ec.SECP256R1())
PUB = KEY.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
ACCOUNT = bytes([0x11] * 16)
DEVICE = bytes([0x22] * 16)

cases = []
for name, nonce, purpose, target in [
    ("key_remove with a credential id", bytes(range(32)), "key_remove", bytes([0xC1, 0xC2, 0xC3])),
    ("policy without a target", bytes([0xAB] * 32), "policy", b""),
    ("revoke a device", bytes([0x05] * 32), "revoke", bytes([0x33] * 16)),
]:
    ch = challenge(nonce, purpose, target, ACCOUNT, DEVICE)
    cases.append({
        "name": name, "nonce": nonce.hex(), "purpose": purpose, "target": target.hex(),
        "account_id": ACCOUNT.hex(), "device_id": DEVICE.hex(), "challenge": ch.hex(),
    })

# One assertion over the first case (flags UP|UV, counter 7), and the ways it must fail.
c0 = cases[0]
ch0 = bytes.fromhex(c0["challenge"])
cdj = json.dumps({"type": "webauthn.get", "challenge": b64u(ch0), "origin": "https://vault.example.com"},
                 separators=(",", ":")).encode()
auth = hashlib.sha256(RP_ID.encode()).digest() + bytes([0x05]) + struct.pack(">I", 7)
sig = KEY.sign(auth + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))
cdj_create = cdj.replace(b"webauthn.get", b"webauthn.create")
sig_create = KEY.sign(auth + hashlib.sha256(cdj_create).digest(), ec.ECDSA(hashes.SHA256()))
auth_noup = auth[:32] + bytes([0x04]) + auth[33:]
sig_noup = KEY.sign(auth_noup + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))
auth_rp = hashlib.sha256(b"evil.example").digest() + auth[32:]
sig_rp = KEY.sign(auth_rp + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))

assertion = {
    "public_key": PUB.hex(), "rp_id": RP_ID, "case": 0,
    "authenticator_data": auth.hex(), "client_data_json": cdj.hex(), "signature": sig.hex(),
    "fail": [
        {"why": "another purpose", "purpose": "policy"},
        {"why": "another target", "target": "c1c2c4"},
        {"why": "another device", "device_id": "33" * 16},
        {"why": "another nonce", "nonce": "00" * 32},
        {"why": "a create ceremony", "client_data_json": cdj_create.hex(), "signature": sig_create.hex()},
        {"why": "no user presence", "authenticator_data": auth_noup.hex(), "signature": sig_noup.hex()},
        {"why": "another rp", "authenticator_data": auth_rp.hex(), "signature": sig_rp.hex()},
        {"why": "a tampered signature", "signature": sig[:-1].hex() + ("00" if sig[-1] != 0 else "01")},
    ],
}

OUT.write_text(json.dumps({
    "generator": "tests/vectors/gen/stepup_vectors.py",
    "spec": "crypto.md §8.2 (derived step-up challenge)",
    "challenges": cases, "assertion": assertion,
}, indent=2) + "\n")
print("wrote", OUT)
