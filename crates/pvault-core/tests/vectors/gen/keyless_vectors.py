#!/usr/bin/env python3
"""Generator for tests/vectors/keyless.json (crypto.md §26.4, §26.5, §26.11; D76, D83).

Independent of the Rust code under test: the byte layouts are re-implemented here from the spec
text (crypto.md §26.5 `device-approval`; `approval-key` as §26.5 states it, "the device-key-change
pattern of §25 with tag pvault/v1/approval-key", laid out as the IP-1 handoff records; §26.11's App
Attest `clientDataHash`; §26.4's approval code and `SHA-256(approval_id ‖ code)`), and every expected
value comes from
  - pyca/cryptography for ECDSA P-256 (RFC 6979 deterministic) and Ed25519 signatures,
  - hashlib for SHA-256,
  - base64 (RFC 4648 base32 with the Crockford alphabet substituted) for the approval code.

All keys, ids and data are synthetic. Run from anywhere:

    python3 -m venv venv && venv/bin/pip install cryptography
    venv/bin/python -I crates/pvault-core/tests/vectors/gen/keyless_vectors.py

It rewrites ../keyless.json. Output is deterministic.
"""

import base64
import hashlib
import json
import pathlib
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE.parent
GEN = "tests/vectors/gen/keyless_vectors.py"
N256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def h(b: bytes) -> str:
    return b.hex()


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def synth(label: str, n: int = 32) -> bytes:
    return sha256(b"pvault synthetic test data: " + label.encode())[:n]


def tag(name: str) -> bytes:
    return name.encode("ascii") + b"\0"


def var(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def p256_key(label: str):
    d = int.from_bytes(synth(label), "big") % (N256 - 1) + 1
    return ec.derive_private_key(d, ec.SECP256R1())


def p256_pub(key) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def p256_sign(key, msg: bytes, low_s=True) -> bytes:
    der = key.sign(msg, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    r, s = decode_dss_signature(der)
    if low_s and s > N256 // 2:
        s = N256 - s
    if not low_s and s <= N256 // 2:
        s = N256 - s
    key.public_key().verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def ed_sign(seed: bytes, msg: bytes) -> bytes:
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed).sign(msg)


def ed_pub(seed: bytes) -> bytes:
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def vec(name, inputs, expected=None, error=None, comment=None):
    assert (expected is None) != (error is None), name
    v = {"name": name}
    if comment:
        v["comment"] = comment
    v["inputs"] = inputs
    v["rng"] = []
    v["expected"] = expected
    v["error"] = error
    return v


ACCOUNT = synth("account_id", 16)
DEVICE = synth("device_id", 16)
OTHER_DEVICE = synth("other device_id", 16)
APPROVAL = synth("approval_id", 16)
ACTION = synth("action_id", 16)
APPROVAL_KEY = p256_key("approval p256 key")
APPROVAL_PUB = p256_pub(APPROVAL_KEY)
DEVICE_P256 = p256_key("device p256 key")
DEVICE_P256_PUB = p256_pub(DEVICE_P256)
DEVICE_ED_SEED = synth("device ed25519 seed")
DEVICE_ED_PUB = ed_pub(DEVICE_ED_SEED)


def approval_msg(op, challenge, target, body, device=DEVICE):
    """crypto.md §26.5: device-op's fields, its own tag, no sign_alg."""
    return tag("pvault/v1/device-approval") + bytes([op]) + challenge + ACCOUNT + device + var(target) + sha256(body)


def device_op_msg(alg, op, challenge, target, body):
    return tag("pvault/v1/device-op") + bytes([alg, op]) + challenge + ACCOUNT + DEVICE + var(target) + sha256(body)


def approval_key_msg(challenge, device_alg, device_pk, approval_pk, device=DEVICE):
    """§25's device-key-change layout, tag pvault/v1/approval-key, the device key in the old-key slot."""
    return (tag("pvault/v1/approval-key") + bytes([2]) + challenge + ACCOUNT + device
            + bytes([device_alg]) + sha256(device_pk) + var(approval_pk))


CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
RFC4648 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def code_of(bits: bytes) -> str:
    assert len(bits) == 5
    return base64.b32encode(bits).decode().translate(str.maketrans(RFC4648, CROCKFORD))


def keyless_vectors():
    out = []

    # --- device-approval (op 0x0C approve, 0x0D cancel) ---
    sigs = {}
    for op, target, label in ((0x0C, APPROVAL, "approve"), (0x0D, ACTION, "cancel")):
        challenge = synth(f"approval challenge {op}")
        body = json.dumps({"code": "7Q2M9XKD"} if op == 0x0C else {}, separators=(",", ":")).encode()
        m = approval_msg(op, challenge, target, body)
        sig = p256_sign(APPROVAL_KEY, m)
        sigs[op] = (challenge, body, sig)
        out.append(vec(
            f"device-approval {label}",
            {"kind": "device-approval", "op_code": op, "challenge": h(challenge), "account_id": h(ACCOUNT),
             "device_id": h(DEVICE), "target": h(target), "body": h(body), "approval_pk": h(APPROVAL_PUB)},
            expected={"message": h(m), "signature": h(sig)},
            comment="P-256 RFC 6979, P1363 low-S",
        ))

    def approval_verify(name, error, op, challenge, target, body, sig, pk=APPROVAL_PUB, comment=None):
        out.append(vec(name, {
            "kind": "device-approval-verify", "op_code": op, "challenge": h(challenge), "account_id": h(ACCOUNT),
            "device_id": h(DEVICE), "target": h(target), "body": h(body), "approval_pk": h(pk), "signature": h(sig),
        }, error=error, comment=comment))

    ch, body, sig = sigs[0x0C]
    approval_verify("approve signature on the deny route", "signature_invalid", 0x0E, ch, APPROVAL, body, sig)
    approval_verify("approve with another code", "signature_invalid", 0x0C, ch, APPROVAL,
                    b'{"code":"7Q2M9XKE"}', sig, comment="the body (the typed code) is signed")
    approval_verify("approve under the device key", "signature_invalid", 0x0C, ch, APPROVAL, body, sig,
                    pk=DEVICE_P256_PUB)
    dev_sig = p256_sign(DEVICE_P256, device_op_msg(2, 0x0C, ch, APPROVAL, body))
    approval_verify("device-op signature is not an approval", "signature_invalid", 0x0C, ch, APPROVAL, body,
                    dev_sig, pk=DEVICE_P256_PUB,
                    comment="DeviceSignKP over device-op, presented as the approval signature (distinct tags)")
    high = p256_sign(APPROVAL_KEY, approval_msg(0x0C, ch, APPROVAL, body), low_s=False)
    approval_verify("approve high-S", "signature_high_s", 0x0C, ch, APPROVAL, body, high)
    ch, body, sig = sigs[0x0D]
    approval_verify("cancel on another action", "signature_invalid", 0x0D, ch, synth("another action", 16), body, sig)
    approval_verify("cancel without a target", "target_mismatch", 0x0D, ch, b"", body, sig)

    # --- approval-key proof of possession ---
    for dev_alg, dev_pk, label in ((2, DEVICE_P256_PUB, "p256 device"), (1, DEVICE_ED_PUB, "ed25519 device")):
        challenge = synth(f"approval-key challenge {label}")
        m = approval_key_msg(challenge, dev_alg, dev_pk, APPROVAL_PUB)
        sig = p256_sign(APPROVAL_KEY, m)
        # Both keys sign (orchestrator 2026-11-25 Q1, following crypto §25).
        dsig = p256_sign(DEVICE_P256, m) if dev_alg == 2 else ed_sign(DEVICE_ED_SEED, m)
        inputs = {"kind": "approval-key", "challenge": h(challenge), "account_id": h(ACCOUNT), "device_id": h(DEVICE),
                  "device_sign_alg": dev_alg, "device_public_key": h(dev_pk), "approval_pk": h(APPROVAL_PUB)}
        if dev_alg == 1:
            inputs["device_seed"] = h(DEVICE_ED_SEED)
        out.append(vec(f"approval-key {label}", inputs,
                       expected={"message": h(m), "signature": h(sig), "device_signature": h(dsig)}))
        if dev_alg == 2:
            def ak_verify(name, error, s, **over):
                i = dict(inputs, kind="approval-key-verify", signature=h(s))
                i.update(over)
                out.append(vec(name, i, error=error))

            ak_verify("approval-key other challenge", "signature_invalid", sig, challenge=h(synth("other")))
            ak_verify("approval-key other device", "signature_invalid", sig, device_id=h(OTHER_DEVICE))
            ak_verify("approval-key other device key", "signature_invalid", sig,
                      device_public_key=h(p256_pub(p256_key("third p256 key"))))
            ak_verify("approval-key signed by the device key", "signature_invalid", p256_sign(DEVICE_P256, m))
            out.append(vec("approval-key device signature by the approval key",
                           dict(inputs, kind="approval-key-device-verify", signature=h(sig)),
                           error="signature_invalid",
                           comment="the approval key's proof presented as the device key's signature"))
            out.append(vec("approval-key device signature other challenge",
                           dict(inputs, kind="approval-key-device-verify", signature=h(dsig),
                                challenge=h(synth("other"))),
                           error="signature_invalid"))

    # --- App Attest clientDataHash ---
    challenge = synth("app attest challenge")
    cdh = sha256(tag("pvault/v1/app-attest") + challenge + sha256(DEVICE_P256_PUB) + sha256(APPROVAL_PUB))
    out.append(vec("app-attest client data hash", {
        "kind": "app-attest", "challenge": h(challenge), "device_public_key": h(DEVICE_P256_PUB),
        "approval_pk": h(APPROVAL_PUB)}, expected={"client_data_hash": h(cdh)}))

    # --- approval codes ---
    for i, bits in enumerate([bytes(5), b"\xff" * 5, synth("code bits 1", 5), synth("code bits 2", 5)]):
        code = code_of(bits)
        out.append(vec(f"approval-code {i}", {"kind": "approval-code", "bits": h(bits), "approval_id": h(APPROVAL)},
                       expected={"code": code, "display": code[:4] + "-" + code[4:],
                                 "code_hash": h(sha256(APPROVAL + code.encode()))}))
    canon = code_of(synth("code bits 1", 5))
    typed_forms = [canon.lower(), canon[:4] + " - " + canon[4:], canon.replace("1", "l").replace("0", "o")]
    for i, typed in enumerate(typed_forms):
        out.append(vec(f"approval-code typed {i}", {"kind": "approval-code-typed", "typed": typed,
                                                   "approval_id": h(APPROVAL)},
                       expected={"code": canon, "code_hash": h(sha256(APPROVAL + canon.encode()))},
                       comment="Crockford decoding: case, I/L = 1, O = 0, spaces and hyphens ignored"))
    for i, typed in enumerate(["", "ABCDEFG", "ABCDEFGHJ", "ABCDEFGU", "ABCD_EFG"]):
        out.append(vec(f"approval-code malformed {i}", {"kind": "approval-code-typed", "typed": typed,
                                                       "approval_id": h(APPROVAL)},
                       error="approval_code_malformed"))
    return out


def main():
    doc = {
        "construction": "keyless",
        "spec": "crypto.md §26",
        "version": 1,
        "source": f"{GEN} (pyca/cryptography ECDSA P-256 RFC 6979 / Ed25519, hashlib, base64)",
        "vectors": keyless_vectors(),
    }
    names = [v["name"] for v in doc["vectors"]]
    assert len(names) == len(set(names))
    (OUT / "keyless.json").write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
