#!/usr/bin/env python3
"""Independent generator for `paste.json` (crypto.md §23, data-model.md §18.1, §13).

Nothing here comes from the Rust code under test. It reuses the two reviewed generators next to it:

- `keys_gen.py`: X-Wing (draft-connolly-cfrg-xwing-kem-10, over kyber-py + OpenSSL X25519) and HPKE
  base mode (RFC 9180, written out over hashlib/hmac + pyca ChaCha20Poly1305), Ed25519 public keys
  (OpenSSL), the small-order X25519 points. Run `keys_gen.py` itself for its self-tests against the
  X-Wing draft's and HPKE-PQ's own vectors.
- `envelope_gen.py`: XChaCha20-Poly1305 (libsodium, cross-checked against HChaCha20 + RFC 8439 on
  every seal), the §4.2 framing and the §6 STREAM.

Signatures are Ed25519 from pyca/cryptography (OpenSSL). The CBOR of the bodies is written by the
small definite-length encoder below (RFC 8949 §3, shortest heads), in the CDDL field order of
data-model §18.1. Byte layouts (info, signed message, ADs, record) are transcribed from crypto.md
§23.2-§23.4 and §23.7.

Synthetic inputs are SHAKE256 of a readable label (keys_gen.synth). Run (from this directory):

    python3 -m venv /tmp/venv-keys && /tmp/venv-keys/bin/pip install -r keys_requirements.txt
    /tmp/venv-keys/bin/python paste_gen.py            # writes ../paste.json

Output is deterministic; re-running gives an identical file. Last run 2026-11-22 with Python 3.13,
cryptography 50.0.2, PyNaCl 1.6.2, kyber-py 1.2.0.
"""

import hashlib
import hmac
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

import envelope_gen as env  # noqa: E402
import keys_gen as kg  # noqa: E402

OUT = os.path.join(os.path.dirname(HERE), "paste.json")
h = kg.h
synth = kg.synth


def tag(name):
    return name.encode("ascii") + b"\x00"


def u32(v):
    return struct.pack(">I", v)


def u64(v):
    return struct.pack(">Q", v)


def sign(seed, msg):
    return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)


# --- CBOR (RFC 8949), definite lengths, shortest heads ---------------------------------------------


def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    raise ValueError(n)


def cbor(v):
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if isinstance(v, int):
        assert v >= 0
        return _head(0, v)
    if isinstance(v, bytes):
        return _head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode("utf-8")
        return _head(3, len(b)) + b
    if isinstance(v, list):
        return _head(4, len(v)) + b"".join(cbor(x) for x in v)
    if isinstance(v, dict):
        return _head(5, len(v)) + b"".join(cbor(k) + cbor(x) for k, x in v.items())
    raise TypeError(type(v))


# --- crypto.md §23.2: the paste-root grant -------------------------------------------------------


def root_info(acct, user_epoch, root_epoch):
    return tag("pvault/v1/paste-root") + acct + u32(user_epoch) + u32(root_epoch)


def root_sig_msg(acct, user_epoch, root_epoch, grant):
    return (tag("pvault/v1/paste-root-sig") + acct + u32(user_epoch) + u32(root_epoch)
            + hashlib.sha256(grant).digest())


def seal_root(pk, acct, user_epoch, root_epoch, root_key, eseed):
    info = root_info(acct, user_epoch, root_epoch)
    enc, ct = kg.hpke_seal_base(pk, info, b"", root_key, eseed)
    grant = enc + ct
    assert len(grant) == 1168
    return info, grant


# --- crypto.md §23.3: the record -------------------------------------------------------------------


def key_wrap_ad(acct, paste_id, root_epoch):
    return tag("pvault/v1/paste-key") + acct + paste_id + u32(root_epoch)


def body_ad(acct, paste_id, sender, created, flags, target):
    return (tag("pvault/v1/paste/body") + b"\x01" + acct + paste_id + sender + u64(created)
            + bytes([flags]) + (target or b"\x00" * 16))


def seal_record(root_key, acct, paste_id, root_epoch, sender, created, flags, target, payload,
                paste_key, wrap_nonce, body_nonce):
    wrapped = wrap_nonce + env.xseal(root_key, wrap_nonce, key_wrap_ad(acct, paste_id, root_epoch),
                                     paste_key)
    assert len(wrapped) == 72
    body = body_nonce + env.xseal(paste_key, body_nonce,
                                  body_ad(acct, paste_id, sender, created, flags, target),
                                  env.frame(payload))
    return b"\x01" + wrapped + body


# --- crypto.md §23.4: files ------------------------------------------------------------------------


def file_ad(acct, paste_id, chunk=65536):
    return tag("pvault/v1/paste/file") + b"\x01" + acct + paste_id + u32(chunk)


# --- crypto.md §23.7: match tags -------------------------------------------------------------------


def normalise(value, card):
    t = value.strip()  # str.strip() strips Unicode whitespace
    if card:
        t = "".join(c for c in t if c in "0123456789")
    return t if len(t) >= 4 else None


def match_tag(key, normalised):
    return hmac.new(key, tag("pvault/v1/paste-match") + normalised.encode("utf-8"),
                    hashlib.sha256).digest()


# --- vectors --------------------------------------------------------------------------------------

ACCT = synth("paste/account-id", 16)
OWNER_XWING = synth("xwing-seed/paste-owner", 32)
_, OWNER_PK = kg.xwing_keygen_derand(OWNER_XWING)
SIGN = {1: synth("ed25519-seed/paste-owner/e1", 32), 2: synth("ed25519-seed/paste-owner/e2", 32),
        3: synth("ed25519-seed/paste-owner/e3", 32)}
SIGN_PK = {e: kg.ed25519_pk(s) for e, s in SIGN.items()}
ROOT_KEY = synth("paste/root-key", 32)
DEV_A = synth("paste/device-a", 16)
DEV_B = synth("paste/device-b", 16)
CREATED = 1_763_800_000_123


def vec(name, inputs, expected=None, error=None, rng=None, comment=None):
    return kg.vec(name, inputs, expected=expected, error=error, rng=rng, comment=comment)


def verifier(current, epochs, account=ACCT):
    return {"account_id": h(account), "current_epoch": current,
            "epoch_keys": {str(e): h(SIGN_PK[e]) for e in epochs}}


def root_vectors():
    out = []
    made = {}
    for user_epoch, root_epoch in ((1, 1), (3, 2)):
        eseed = synth(f"paste/root-eseed/{user_epoch}-{root_epoch}", 64)
        info, grant = seal_root(OWNER_PK, ACCT, user_epoch, root_epoch, ROOT_KEY, eseed)
        assert kg.hpke_open_base(OWNER_XWING, grant[:1120], info, b"", grant[1120:]) == ROOT_KEY
        msg = root_sig_msg(ACCT, user_epoch, root_epoch, grant)
        sig = sign(SIGN[user_epoch], msg)
        made[(user_epoch, root_epoch)] = (grant, sig)
        out.append(vec(
            f"root/seal-open-u{user_epoch}-r{root_epoch}",
            {"op": "root_seal", "account_id": h(ACCT), "recipient_seed": h(OWNER_XWING),
             "sign_seed": h(SIGN[user_epoch]), "user_key_epoch": user_epoch,
             "paste_root_epoch": root_epoch, "root_key": h(ROOT_KEY),
             "verifier": verifier(user_epoch, range(1, user_epoch + 1))},
            rng=[eseed],
            expected={"info": h(info), "grant": h(grant), "grant_hash": h(hashlib.sha256(grant).digest()),
                      "sig_message": h(msg), "sig": h(sig), "sign_pk": h(SIGN_PK[user_epoch])},
            comment="seal draws one 64 B X-Wing encapsulation seed; verify + open return root_key",
        ))

    grant, sig = made[(1, 1)]

    def neg(name, error, grant=grant, sig=sig, user_epoch=1, root_epoch=1, ver=None, comment=None):
        out.append(vec(
            f"root/{name}",
            {"op": "root_open", "account_id": h(ACCT), "recipient_seed": h(OWNER_XWING),
             "user_key_epoch": user_epoch, "paste_root_epoch": root_epoch, "grant": h(grant),
             "sig": h(sig), "verifier": ver or verifier(1, [1])},
            error=error, comment=comment))

    # A server plants a root key it knows: HPKE base mode lets anyone seal to the owner's key, so
    # the grant opens, but it isn't signed by the owner's UserSignKP.
    evil_key = synth("paste/planted-root-key", 32)
    _, planted = seal_root(OWNER_PK, ACCT, 1, 1, evil_key, synth("paste/planted-eseed", 64))
    evil_sign = synth("ed25519-seed/attacker", 32)
    neg("planted-other-signer", "paste_root_signature_invalid", grant=planted,
        sig=sign(evil_sign, root_sig_msg(ACCT, 1, 1, planted)),
        comment="valid HPKE grant to the owner, signed by a key that isn't the epoch's")
    neg("planted-unsigned", "paste_root_signature_invalid", grant=planted, sig=b"\x00" * 64)
    neg("signature-over-other-grant", "paste_root_signature_invalid", grant=planted, sig=sig,
        comment="the owner's real signature, moved onto another grant")
    neg("claims-other-user-epoch", "paste_root_signature_invalid", user_epoch=2,
        ver={"account_id": h(ACCT), "current_epoch": 2,
             "epoch_keys": {"1": h(SIGN_PK[1]), "2": h(SIGN_PK[1])}},
        comment="signed for user epoch 1, served as epoch 2 (the signed message binds the epoch)")
    neg("claims-other-root-epoch", "paste_root_signature_invalid", root_epoch=2)
    neg("unknown-user-epoch", "paste_root_unknown_epoch", user_epoch=2,
        comment="the verified chain has no key for epoch 2 yet: sync first")
    neg("user-epoch-0", "invalid_epoch", user_epoch=0)
    neg("root-epoch-0", "invalid_epoch", root_epoch=0)
    neg("other-account", "paste_root_wrong_account",
        ver=verifier(1, [1], account=synth("paste/other-account", 16)))
    neg("stale-user-epoch", "paste_root_stale_epoch", ver=verifier(2, [1, 2]),
        comment="verifies under epoch 1's key, but the device is at epoch 2 and holds only that seed")
    low = grant[:1088] + kg.small_order_points()[0][1] + grant[1120:]
    neg("low-order-ephemeral", "x25519_low_order", grant=low,
        sig=sign(SIGN[1], root_sig_msg(ACCT, 1, 1, low)),
        comment="ephemeral X25519 part u=0, signed by the owner: refused before decapsulation (§3.3)")
    bad_ct = grant[:1130] + bytes([grant[1130] ^ 1]) + grant[1131:]
    neg("modified-ciphertext", "grant_open_failed", grant=bad_ct,
        sig=sign(SIGN[1], root_sig_msg(ACCT, 1, 1, bad_ct)))
    neg("short-grant", "grant_malformed", grant=grant[:-1])
    return out


def text_body(text, secret=False, title=None):
    d = {"v": 1, "kind": "text", "text": text, "secret": secret}
    if title is not None:
        d["title"] = title
    return d


def record_vectors():
    out = []
    file_body = {
        "v": 1, "kind": "file",
        "file": {"name": "synthetic.png", "mime": "image/png", "size": 70000, "chunk_size": 65536,
                 "blob_hash": synth("paste/file-blob-hash", 32), "key": synth("paste/file-key", 32),
                 "width": 64, "height": 48},
        "secret": False, "source": "clipboard",
    }
    cases = [
        ("text-untargeted", text_body("synthetic paste text"), 0, None, False),
        ("secret-once-targeted", text_body("synthetic-secret-value", True, "Synthetic"), 1, DEV_B,
         False),
        ("long-text", text_body("x" * 300), 0, None, False),
        ("file-body", file_body, 0, DEV_B, True),
    ]
    base = None
    for name, body, flags, target, has_blob in cases:
        pid = synth(f"paste/paste-id/{name}", 16)
        payload = cbor(body)
        pk, wn, bn = (synth(f"paste/paste-key/{name}", 32), synth(f"paste/wrap-nonce/{name}", 24),
                      synth(f"paste/body-nonce/{name}", 24))
        record = seal_record(ROOT_KEY, ACCT, pid, 1, DEV_A, CREATED, flags, target, payload, pk, wn, bn)
        inputs = {"op": "record_seal", "root_key": h(ROOT_KEY), "account_id": h(ACCT),
                  "paste_id": h(pid), "paste_root_epoch": 1, "sender_device_id": h(DEV_A),
                  "client_created_at": CREATED, "flags": flags,
                  "target_device_id": h(target) if target else None, "payload": h(payload),
                  "has_blob": has_blob}
        out.append(vec(
            f"record/{name}", inputs, rng=[pk, wn, bn],
            expected={"key_wrap_ad": h(key_wrap_ad(ACCT, pid, 1)),
                      "body_ad": h(body_ad(ACCT, pid, DEV_A, CREATED, flags, target)),
                      "record": h(record), "padded_len": env.padded_len(len(payload))},
            comment="draws PasteKey (32), wrap nonce (24), body nonce (24); payload is the body CBOR "
                    "in data-model §18.1 field order, which the core's encoder reproduces"))
        if base is None:
            base = (inputs, record)

    inputs, record = base

    def neg(name, error, record=record, comment=None, **over):
        i = dict(inputs, op="record_open", record=h(record))
        del i["payload"]
        i.update(over)
        out.append(vec(f"record/{name}", i, error=error, comment=comment))

    neg("tamper-sender", "decrypt_failed", sender_device_id=h(DEV_B),
        comment="a server re-attributing the paste to another device")
    neg("tamper-time", "decrypt_failed", client_created_at=CREATED + 1)
    neg("tamper-one-time-flag", "decrypt_failed", flags=1)
    neg("tamper-target", "decrypt_failed", target_device_id=h(DEV_B))
    neg("tamper-root-epoch", "decrypt_failed", paste_root_epoch=2,
        comment="the key wrap AD binds the root epoch")
    neg("tamper-paste-id", "decrypt_failed", paste_id=h(synth("paste/paste-id/other", 16)))
    neg("tamper-account", "decrypt_failed", account_id=h(synth("paste/other-account", 16)))
    neg("wrong-root-key", "decrypt_failed", root_key=h(synth("paste/root-key-2", 32)))
    neg("reserved-flag-bit", "paste_bad_flags", flags=2)
    neg("root-epoch-0", "invalid_epoch", paste_root_epoch=0)
    neg("format-byte", "unsupported_format", record=b"\x02" + record[1:])
    neg("truncated", "paste_record_malformed", record=record[:368])
    neg("flipped-body-byte", "decrypt_failed", record=record[:200] + bytes([record[200] ^ 1]) + record[201:])

    # A file body on a paste without a blob (§23.5 check 3).
    pid = synth("paste/paste-id/file-without-blob", 16)
    payload = cbor(file_body)
    pk, wn, bn = (synth("paste/paste-key/fwb", 32), synth("paste/wrap-nonce/fwb", 24),
                  synth("paste/body-nonce/fwb", 24))
    rec = seal_record(ROOT_KEY, ACCT, pid, 1, DEV_A, CREATED, 0, None, payload, pk, wn, bn)
    i = dict(inputs, op="record_open", paste_id=h(pid), record=h(rec), has_blob=False)
    del i["payload"]
    out.append(vec("record/file-without-blob", i, error="paste_file_without_blob"))

    # A body that breaks data-model §18.1 is refused whole.
    for name, body in (("body-text-and-file", dict(text_body("a"), file=file_body["file"])),
                       ("body-unknown-kind", {"v": 1, "kind": "audio", "secret": False}),
                       ("body-v0", dict(text_body("a"), v=0))):
        pid = synth(f"paste/paste-id/{name}", 16)
        pk, wn, bn = (synth(f"paste/paste-key/{name}", 32), synth(f"paste/wrap-nonce/{name}", 24),
                      synth(f"paste/body-nonce/{name}", 24))
        rec = seal_record(ROOT_KEY, ACCT, pid, 1, DEV_A, CREATED, 0, None, cbor(body), pk, wn, bn)
        i = dict(inputs, op="record_open", paste_id=h(pid), record=h(rec))
        del i["payload"]
        err = "unsupported_version" if name == "body-v0" else "invalid_value"
        out.append(vec(f"record/{name}", i, error=err))
    return out


def file_vectors():
    out = []
    key = synth("paste/file-key", 32)
    pid = synth("paste/paste-id/file", 16)
    ad = file_ad(ACCT, pid)
    for n in (0, 1, 65536, 65537):
        prefix = synth(f"paste/file-prefix/{n}", 19)
        pt = env.pattern(n)
        blob = env.stream_blob(key, prefix, ad, pt)
        exp = {"ad": h(ad), "blob_hash": h(hashlib.sha256(blob).digest()), "blob_len": len(blob)}
        if n <= 1:
            exp["blob"] = h(blob)
        out.append(vec(
            f"file/len-{n}",
            {"op": "file_encrypt", "key": h(key), "account_id": h(ACCT), "paste_id": h(pid),
             "plaintext_len": n},
            rng=[prefix], expected=exp,
            comment="§6 STREAM with the paste file AD; plaintext byte i = i mod 251"))
    return out


def match_vectors():
    out = []
    key = synth("paste/match-key", 32)
    for name, value, card in (
        ("password-trimmed", "  hunter2-synthetic \n", False),
        ("unicode-kept", "　pässwörd-synth ", False),
        ("card-digits-only", " 4111 1111-1111 1111 ", True),
        ("four-chars", "abcd", False),
        ("too-short", " abc ", False),
        ("card-too-short", "12-3", True),
    ):
        n = normalise(value, card)
        out.append(vec(
            f"match/{name}",
            {"op": "match_tag", "match_key": h(key), "value": value, "card_number": card},
            expected={"normalised": n, "tag": h(match_tag(key, n)) if n is not None else None},
            comment="HMAC-SHA256(MatchKey, \"pvault/v1/paste-match\"\\0 || normalised); "
                    "null = not stored (under 4 characters)"))
    return out


def main():
    doc = {
        "construction": "paste",
        "spec": "crypto.md §23",
        "version": 1,
        "source": "tests/vectors/gen/paste_gen.py (X-Wing/HPKE from keys_gen.py, XChaCha20-Poly1305, "
                  "framing and STREAM from envelope_gen.py, Ed25519 from pyca/cryptography, CBOR by a "
                  "small RFC 8949 encoder). inputs.op selects the operation; ids and keys are synthetic.",
        "vectors": root_vectors() + record_vectors() + file_vectors() + match_vectors(),
    }
    with open(OUT, "w") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(f"wrote {OUT} ({len(doc['vectors'])} vectors)")


if __name__ == "__main__":
    main()
