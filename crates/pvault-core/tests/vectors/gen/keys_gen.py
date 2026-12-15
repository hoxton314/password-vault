#!/usr/bin/env python3
"""Independent generator for `bundle.json` and `hpke.json` (crypto.md §3.1-§3.3, §13).

Nothing here comes from the Rust code under test. The expected values are computed with independent
implementations:

- X-Wing (draft-connolly-cfrg-xwing-kem-10 §5): written out below from the draft's own definitions,
  over `kyber-py` (pure-Python FIPS 203 ML-KEM-768: KeyGen_internal, Encaps_internal, Decaps),
  `cryptography`'s X25519 (OpenSSL), and `hashlib` SHAKE256 / SHA3-256. The ML-KEM public key is
  cross-checked against a second ML-KEM implementation (`cryptography`'s MLKEM768, OpenSSL/AWS-LC).
- HPKE base mode (RFC 9180 §5.1, §5.2): key schedule written out from the RFC with `hmac`/`hashlib`
  HKDF-SHA256, and `cryptography`'s ChaCha20Poly1305.
- XChaCha20-Poly1305 for the bundle: PyNaCl (libsodium's `crypto_aead_xchacha20poly1305_ietf`).
- Ed25519 public keys from seeds: `cryptography` (OpenSSL).

Before writing anything, the generator checks its X-Wing and HPKE code against two upstream sources,
pinned by SHA-256, which are also copied verbatim into `hpke.json` as known-answer vectors:

- the X-Wing draft's own test vectors (github.com/dconnolly/draft-connolly-cfrg-xwing-kem,
  `spec/test-vectors.json`; identical to the file shipped in the `x-wing` 0.1.1 crate);
- the HPKE-PQ reference test vectors (github.com/hpkewg/hpke-pq at commit 6433c8f, `test-vectors.json`;
  identical to `rust-hpke`'s `test-vectors/pq-6433c8f.json`), of which we keep the one vector for our
  exact suite: KEM X-Wing 0x647a, KDF HKDF-SHA256 0x0001, AEAD ChaCha20Poly1305 0x0003, base mode.

Synthetic inputs (seeds, keys, ids, nonces) are SHAKE256 of a readable label, so they are reproducible
and obviously not real keys.

Run (from this directory):

    python3 -m venv /tmp/venv-keys && /tmp/venv-keys/bin/pip install -r keys_requirements.txt
    /tmp/venv-keys/bin/python -I keys_gen.py            # downloads the two upstream files
    /tmp/venv-keys/bin/python -I keys_gen.py --xwing-draft F --hpke-pq F   # or uses local copies

It writes `../bundle.json` and `../hpke.json`. Output is deterministic; re-running must give identical
files (a changed `expected` value needs a spec change, crypto.md §13).
"""

import argparse
import hashlib
import hmac
import json
import os
import struct
import sys
import urllib.request

import nacl.bindings as sodium
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from kyber_py.ml_kem import ML_KEM_768

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.dirname(HERE)

XWING_DRAFT_URL = (
    "https://raw.githubusercontent.com/dconnolly/draft-connolly-cfrg-xwing-kem/main/spec/test-vectors.json"
)
XWING_DRAFT_SHA256 = "409efe197550b22985b4a0419418a0c5f2c2b193426c55bd998399ec8d3e614d"
HPKE_PQ_URL = (
    "https://raw.githubusercontent.com/hpkewg/hpke-pq/6433c8fce0b8b749dfc86c1095081a88698ccfab/test-vectors.json"
)
HPKE_PQ_SHA256 = "35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c"

# HPKE suite of crypto.md §3.3 (D35).
KEM_ID_XWING = 0x647A  # draft-connolly-cfrg-xwing-kem-10 §7 ("25722 = 25519 + 203")
KDF_ID_HKDF_SHA256 = 0x0001
AEAD_ID_CHACHA20POLY1305 = 0x0003

FMT_V1 = 0x01
P25519 = 2**255 - 19


def h(b: bytes) -> str:
    return b.hex()


def synth(label: str, n: int) -> bytes:
    """Synthetic test bytes: SHAKE256("pvault-test/" + label), n bytes."""
    return hashlib.shake_256(b"pvault-test/" + label.encode()).digest(n)


def tag(name: str) -> bytes:
    return name.encode("ascii") + b"\x00"


def u32(v: int) -> bytes:
    return struct.pack(">I", v)


# --- X-Wing, draft-connolly-cfrg-xwing-kem-10 §5 ---------------------------------------------------

XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")  # "\./" "/^\"


def x25519(k: bytes, u: bytes) -> bytes:
    """X25519 via OpenSSL. Raises ValueError if the result is all-zero (small-order u)."""
    return X25519PrivateKey.from_private_bytes(k).exchange(X25519PublicKey.from_public_bytes(u))


def x25519_base(k: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(k).public_key().public_bytes_raw()


def xwing_expand(sk: bytes):
    assert len(sk) == 32
    expanded = hashlib.shake_256(sk).digest(96)
    pk_m, sk_m = ML_KEM_768._keygen_internal(expanded[0:32], expanded[32:64])
    # Second, independent ML-KEM implementation must agree on the public key.
    other = mlkem.MLKEM768PrivateKey.from_seed_bytes(expanded[0:64]).public_key().public_bytes_raw()
    assert other == pk_m, "kyber-py and cryptography disagree on ML-KEM-768 KeyGen"
    sk_x = expanded[64:96]
    pk_x = x25519_base(sk_x)
    return sk_m, sk_x, pk_m, pk_x


def xwing_keygen_derand(sk: bytes):
    _, _, pk_m, pk_x = xwing_expand(sk)
    return sk, pk_m + pk_x


def xwing_combiner(ss_m, ss_x, ct_x, pk_x) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def xwing_encaps_derand(pk: bytes, eseed: bytes):
    assert len(pk) == 1216 and len(eseed) == 64
    pk_m, pk_x = pk[0:1184], pk[1184:1216]
    ek_x = eseed[32:64]
    ct_x = x25519_base(ek_x)
    ss_x = x25519(ek_x, pk_x)
    ss_m, ct_m = ML_KEM_768._encaps_internal(pk_m, eseed[0:32])
    return xwing_combiner(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x


def xwing_decaps(ct: bytes, sk: bytes) -> bytes:
    sk_m, sk_x, _, pk_x = xwing_expand(sk)
    ct_m, ct_x = ct[0:1088], ct[1088:1120]
    ss_m = ML_KEM_768.decaps(sk_m, ct_m)
    ss_x = x25519(sk_x, ct_x)
    return xwing_combiner(ss_m, ss_x, ct_x, pk_x)


# --- HPKE base mode, RFC 9180 §5.1 (two-stage KDF HKDF-SHA256) -------------------------------------


def suite_id(kem=KEM_ID_XWING, kdf=KDF_ID_HKDF_SHA256, aead=AEAD_ID_CHACHA20POLY1305) -> bytes:
    return b"HPKE" + struct.pack(">HHH", kem, kdf, aead)


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt if salt else b"\x00" * 32, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def labeled_extract(sid, salt, label, ikm):
    return hkdf_extract(salt, b"HPKE-v1" + sid + label + ikm)


def labeled_expand(sid, prk, label, info, length):
    return hkdf_expand(prk, struct.pack(">H", length) + b"HPKE-v1" + sid + label + info, length)


def key_schedule_base(shared_secret: bytes, info: bytes, sid: bytes):
    psk_id_hash = labeled_extract(sid, b"", b"psk_id_hash", b"")
    info_hash = labeled_extract(sid, b"", b"info_hash", info)
    ctx = b"\x00" + psk_id_hash + info_hash
    secret = labeled_extract(sid, shared_secret, b"secret", b"")
    key = labeled_expand(sid, secret, b"key", ctx, 32)
    base_nonce = labeled_expand(sid, secret, b"base_nonce", ctx, 12)
    exporter = labeled_expand(sid, secret, b"exp", ctx, 32)
    return key, base_nonce, exporter


def hpke_seal_base(pk: bytes, info: bytes, aad: bytes, pt: bytes, eseed: bytes):
    """SealBase (RFC 9180 §6.1) with X-Wing EncapsulateDerand; returns (enc, ct||tag)."""
    ss, enc = xwing_encaps_derand(pk, eseed)
    key, nonce, _ = key_schedule_base(ss, info, suite_id())
    return enc, ChaCha20Poly1305(key).encrypt(nonce, pt, aad)


def hpke_open_base(sk: bytes, enc: bytes, info: bytes, aad: bytes, ct: bytes) -> bytes:
    ss = xwing_decaps(enc, sk)
    key, nonce, _ = key_schedule_base(ss, info, suite_id())
    return ChaCha20Poly1305(key).decrypt(nonce, ct, aad)


# --- upstream known-answer files --------------------------------------------------------------------


def load_pinned(path, url, sha):
    if path:
        data = open(path, "rb").read()
    else:
        with urllib.request.urlopen(url, timeout=60) as r:
            data = r.read()
    got = hashlib.sha256(data).hexdigest()
    if got != sha:
        sys.exit(f"{path or url}: SHA-256 {got} != pinned {sha}")
    return json.loads(data)


def self_test_xwing_draft(tvs):
    for i, tv in enumerate(tvs):
        seed, eseed = bytes.fromhex(tv["seed"]), bytes.fromhex(tv["eseed"])
        sk, pk = xwing_keygen_derand(seed)
        assert h(sk) == tv["sk"] and h(pk) == tv["pk"], f"x-wing draft vector {i}: keygen"
        ss, ct = xwing_encaps_derand(pk, eseed)
        assert h(ss) == tv["ss"] and h(ct) == tv["ct"], f"x-wing draft vector {i}: encaps"
        assert h(xwing_decaps(ct, sk)) == tv["ss"], f"x-wing draft vector {i}: decaps"


def pick_suite_vector(tvs):
    ours = [
        tv
        for tv in tvs
        if (tv["kem_id"], tv["kdf_id"], tv["aead_id"], tv["mode"])
        == (KEM_ID_XWING, KDF_ID_HKDF_SHA256, AEAD_ID_CHACHA20POLY1305, 0)
    ]
    assert len(ours) == 1, "expected exactly one vector for our suite"
    return ours[0]


def self_test_hpke_pq(tv):
    sk, pk = bytes.fromhex(tv["skRm"]), bytes.fromhex(tv["pkRm"])
    assert xwing_keygen_derand(sk)[1] == pk, "hpke-pq: pkRm from skRm"
    assert bytes.fromhex(tv["suite_id"]) == suite_id()
    ss, enc = xwing_encaps_derand(pk, bytes.fromhex(tv["ikmE"]))
    assert h(ss) == tv["shared_secret"] and h(enc) == tv["enc"], "hpke-pq: encap"
    info = bytes.fromhex(tv["info"])
    key, base_nonce, exporter = key_schedule_base(ss, info, suite_id())
    assert (h(key), h(base_nonce), h(exporter)) == (
        tv["key"],
        tv["base_nonce"],
        tv["exporter_secret"],
    ), "hpke-pq: key schedule"
    for seq, e in enumerate(tv["encryptions"]):
        nonce = (int.from_bytes(base_nonce, "big") ^ seq).to_bytes(12, "big")
        assert h(nonce) == e["nonce"]
        ct = ChaCha20Poly1305(key).encrypt(nonce, bytes.fromhex(e["pt"]), bytes.fromhex(e["aad"]))
        assert h(ct) == e["ct"], f"hpke-pq: encryption {seq}"
    # Our one-shot seal/open path over the same inputs (sequence 0).
    e0 = tv["encryptions"][0]
    enc2, ct2 = hpke_seal_base(pk, info, bytes.fromhex(e0["aad"]), bytes.fromhex(e0["pt"]), bytes.fromhex(tv["ikmE"]))
    assert h(enc2) == tv["enc"] and h(ct2) == e0["ct"]
    assert h(hpke_open_base(sk, enc2, info, bytes.fromhex(e0["aad"]), ct2)) == e0["pt"]


# --- small-order X25519 points ----------------------------------------------------------------------


def le32(n: int) -> bytes:
    return n.to_bytes(32, "little")


def small_order_points():
    """u-coordinates on which X25519 yields all-zero for every clamped scalar (curve order | 8, twist
    order | 4), plus non-canonical (>= p) and bit-255 encodings of them. Each one is confirmed below
    with OpenSSL, which refuses an all-zero X25519 result."""
    order8a = 325606250916557431795983626356110631294008115727848805560023387167927233504
    order8b = 39382357235489614581723060781553021112529911719440698176882885853963445705823
    pts = [
        ("u=0", le32(0)),
        ("u=1", le32(1)),
        ("order-8 point a", le32(order8a)),
        ("order-8 point b", le32(order8b)),
        ("u=p-1", le32(P25519 - 1)),
        ("u=p (non-canonical 0)", le32(P25519)),
        ("u=p+1 (non-canonical 1)", le32(P25519 + 1)),
        ("u=0 with bit 255 set", le32(0)[:31] + b"\x80"),
        ("order-8 point a with bit 255 set", le32(order8a)[:31] + bytes([le32(order8a)[31] | 0x80])),
    ]
    for name, u in pts:
        for k in (b"\x01" * 32, synth("small-order-check", 32)):
            try:
                x25519(k, u)
            except ValueError:
                continue
            raise AssertionError(f"{name} is not small-order")
    # And a regular point is not refused.
    x25519(synth("small-order-check", 32), x25519_base(synth("regular-point", 32)))
    return pts


# --- our constructions ------------------------------------------------------------------------------


def grant_info(vault_id: bytes, recipient: bytes, epoch: int) -> bytes:
    return tag("pvault/v1/vault-key") + vault_id + recipient + u32(epoch)


def ed25519_pk(seed: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()


def kdf_params(m_kib: int, t: int, p: int, salt: bytes) -> bytes:
    assert len(salt) == 16
    return bytes([0x01]) + struct.pack(">III", m_kib, t, p) + salt  # crypto.md §2.2, 29 B


def ad_kek(account_id, epoch, kp):
    return tag("pvault/v1/bundle/kek") + account_id + u32(epoch) + kp


def ad_recovery(account_id, epoch, gen):
    return tag("pvault/v1/bundle/recovery") + account_id + u32(epoch) + u32(gen)


def xchacha_seal(key, nonce, pt, ad):
    return nonce + sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(pt, ad, nonce, key)


def xchacha_open(key, blob, ad):
    return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(blob[24:], ad, blob[:24], key)


def vec(name, inputs, expected=None, error=None, rng=None, comment=None):
    v = {"name": name}
    if comment:
        v["comment"] = comment
    v["inputs"] = inputs
    v["rng"] = [h(r) for r in (rng or [])]
    v["expected"] = expected
    v["error"] = error
    assert (expected is None) != (error is None)
    return v


def build_hpke(xwing_tvs, pq_tv):
    out = []
    # 1. X-Wing draft vectors.
    for i, tv in enumerate(xwing_tvs):
        out.append(
            vec(
                f"xwing-draft-{i + 1}",
                {"kind": "xwing-draft", "seed": tv["seed"], "eseed": tv["eseed"]},
                expected={"sk": tv["sk"], "pk": tv["pk"], "ct": tv["ct"], "ss": tv["ss"]},
                comment="draft-connolly-cfrg-xwing-kem spec/test-vectors.json, verbatim",
            )
        )
    # 2. HPKE-PQ KAT for our exact suite.
    tv = pq_tv
    out.append(
        vec(
            "hpke-pq-xwing-hkdfsha256-chacha20poly1305-base",
            {
                "kind": "hpke-kat",
                "kem_id": tv["kem_id"],
                "kdf_id": tv["kdf_id"],
                "aead_id": tv["aead_id"],
                "mode": tv["mode"],
                "info": tv["info"],
                "ikmR": tv["ikmR"],
                "ikmE": tv["ikmE"],
                "skRm": tv["skRm"],
                "pkRm": tv["pkRm"],
                "encryptions": tv["encryptions"],
                "exports": tv["exports"],
            },
            expected={
                "suite_id": tv["suite_id"],
                "enc": tv["enc"],
                "shared_secret": tv["shared_secret"],
                "key": tv["key"],
                "base_nonce": tv["base_nonce"],
                "exporter_secret": tv["exporter_secret"],
            },
            comment="hpkewg/hpke-pq@6433c8f test-vectors.json (= rust-hpke pq-6433c8f.json), the one vector for KEM 0x647a / KDF 0x0001 / AEAD 0x0003, verbatim",
        )
    )

    # 3. Our grants (crypto.md §3.3).
    def grant_case(label, epoch, seed_label="recipient-1"):
        seed = synth(f"xwing-seed/{seed_label}", 32)
        _, pk = xwing_keygen_derand(seed)
        vk = synth(f"vault-key/{label}", 32)
        vault_id = synth(f"vault-id/{label}", 16)
        acct = synth(f"account-id/{seed_label}", 16)
        eseed = synth(f"grant-eseed/{label}", 64)
        info = grant_info(vault_id, acct, epoch)
        enc, ct = hpke_seal_base(pk, info, b"", vk, eseed)
        grant = enc + ct
        assert len(grant) == 1168
        assert hpke_open_base(seed, enc, info, b"", ct) == vk
        return dict(seed=seed, pk=pk, vk=vk, vault_id=vault_id, acct=acct, eseed=eseed, epoch=epoch,
                    info=info, grant=grant)

    def grant_inputs(g, **over):
        d = {
            "kind": "grant",
            "recipient_seed": h(g["seed"]),
            "vault_key": h(g["vk"]),
            "vault_id": h(g["vault_id"]),
            "recipient_account_id": h(g["acct"]),
            "vault_key_epoch": g["epoch"],
        }
        d.update(over)
        return d

    cases = [grant_case("epoch-1", 1), grant_case("epoch-7", 7), grant_case("epoch-max", 0xFFFFFFFF, "recipient-2")]
    for g in cases:
        out.append(
            vec(
                f"grant-seal-open-{g['epoch']:#x}",
                grant_inputs(g),
                rng=[g["eseed"]],
                expected={
                    "recipient_pk": h(g["pk"]),
                    "info": h(g["info"]),
                    "grant": h(g["grant"]),
                    "grant_hash": h(hashlib.sha256(g["grant"]).digest()),
                },
                comment="seal draws one 64 B X-Wing encapsulation seed; open returns vault_key",
            )
        )

    g = cases[0]
    gh = lambda b: h(hashlib.sha256(b).digest())  # noqa: E731

    def open_neg(name, grant, error, comment=None, **over):
        d = grant_inputs(g, kind="grant-open", grant=h(grant), grant_hash=gh(grant))
        d.pop("vault_key")
        d.update(over)
        out.append(vec(name, d, error=error, comment=comment))

    other_vault = synth("vault-id/other", 16)
    other_acct = synth("account-id/other", 16)
    open_neg("grant-open-wrong-vault-id", g["grant"], "grant_open_failed", vault_id=h(other_vault))
    open_neg("grant-open-wrong-recipient-account-id", g["grant"], "grant_open_failed", recipient_account_id=h(other_acct))
    open_neg("grant-open-wrong-epoch", g["grant"], "grant_open_failed", vault_key_epoch=2)
    open_neg("grant-open-wrong-recipient-key", g["grant"], "grant_open_failed",
             recipient_seed=h(synth("xwing-seed/recipient-2", 32)))
    flip = bytearray(g["grant"]); flip[100] ^= 0x01
    open_neg("grant-open-mlkem-ciphertext-bitflip", bytes(flip), "grant_open_failed",
             comment="ML-KEM implicit rejection gives another shared secret, so the AEAD fails")
    flip = bytearray(g["grant"]); flip[1100] ^= 0x01
    open_neg("grant-open-x25519-ciphertext-bitflip", bytes(flip), "grant_open_failed")
    flip = bytearray(g["grant"]); flip[1130] ^= 0x80
    open_neg("grant-open-aead-ciphertext-bitflip", bytes(flip), "grant_open_failed")
    flip = bytearray(g["grant"]); flip[-1] ^= 0x01
    open_neg("grant-open-tag-bitflip", bytes(flip), "grant_open_failed")
    open_neg("grant-open-truncated", g["grant"][:-1], "grant_malformed")
    open_neg("grant-open-extended", g["grant"] + b"\x00", "grant_malformed")
    open_neg("grant-open-encapsulation-only", g["grant"][:1120], "grant_malformed")
    open_neg("grant-open-empty", b"", "grant_malformed")
    d = grant_inputs(g, kind="grant-open", grant=h(g["grant"]), grant_hash=gh(g["grant"][:-1]))
    d.pop("vault_key")
    out.append(vec("grant-open-hash-mismatch", d, error="grant_hash_mismatch",
                   comment="the grant's SHA-256 must equal the verified manifest's grant_hash before anything else"))
    # The verified manifest entry (vault_id, vault_key_epoch, grant_hash) is the harness's
    # `VerifiedGrant`; it defaults to the open context, `verified_*` inputs override it.
    open_neg("grant-open-context-other-epoch-than-manifest", g["grant"], "grant_context_mismatch",
             verified_vault_key_epoch=2,
             comment="the context must name the vault and vault_key_epoch of the verified manifest entry")
    open_neg("grant-open-context-other-vault-than-manifest", g["grant"], "grant_context_mismatch",
             verified_vault_id=h(other_vault))
    open_neg("grant-open-vault-key-epoch-zero", g["grant"], "invalid_epoch", vault_key_epoch=0,
             comment="crypto.md §3.3: vault_key_epoch starts at 1; refused before decapsulation")
    d = grant_inputs(g, kind="grant-seal", vault_key_epoch=0)
    out.append(vec("grant-seal-vault-key-epoch-zero", d, rng=[g["eseed"]], error="invalid_epoch",
                   comment="crypto.md §3.3: writers must not use vault_key_epoch 0; refused before the seed is drawn"))

    for pname, u in small_order_points():
        bad = g["grant"][:1088] + u + g["grant"][1120:]
        open_neg(f"grant-open-small-order-ct-x ({pname})", bad, "x25519_low_order",
                 comment="X25519 part of the encapsulation is a small-order point (all-zero shared secret)")

    # 4. Recipient public keys (seal side).
    good_pk = cases[0]["pk"]
    for pname, u in small_order_points():
        bad = good_pk[:1184] + u
        out.append(vec(f"recipient-pk-small-order-x25519 ({pname})",
                       {"kind": "recipient-pk", "public_key": h(bad)}, error="x25519_low_order"))
    bad = bytearray(good_pk)
    bad[0] = 0xFF
    bad[1] |= 0x0F  # first 12-bit coefficient = 0xfff >= q = 3329
    bad = bytes(bad)
    try:
        mlkem.MLKEM768PublicKey.from_public_bytes(bad[:1184])
        raise AssertionError("cryptography accepted an out-of-range ML-KEM coefficient")
    except ValueError:
        pass
    try:
        ML_KEM_768._encaps_internal(bad[:1184], b"\x00" * 32)
        raise AssertionError("kyber-py accepted an out-of-range ML-KEM coefficient")
    except ValueError:
        pass
    out.append(vec("recipient-pk-mlkem-modulus-check", {"kind": "recipient-pk", "public_key": h(bad)},
                   error="public_key_invalid", comment="FIPS 203 §7.2 encapsulation key check"))
    out.append(vec("recipient-pk-short", {"kind": "recipient-pk", "public_key": h(good_pk[:-1])},
                   error="public_key_invalid"))
    out.append(vec("recipient-pk-long", {"kind": "recipient-pk", "public_key": h(good_pk + b"\x00")},
                   error="public_key_invalid"))
    out.append(vec("recipient-pk-valid", {"kind": "recipient-pk", "public_key": h(good_pk)},
                   expected={"public_key": h(good_pk)}))
    return {
        "construction": "hpke",
        "spec": "crypto.md §3.3",
        "version": 1,
        "source": "tests/vectors/gen/keys_gen.py (independent Python: kyber-py + cryptography + hashlib); KATs verbatim from draft-connolly-cfrg-xwing-kem and hpkewg/hpke-pq@6433c8f",
        "vectors": out,
    }


def build_bundle():
    out = []
    acct = synth("account-id/recipient-1", 16)
    kp = kdf_params(65536, 3, 1, synth("kdf-salt/1", 16))

    def seeds(label):
        return synth(f"xwing-seed/{label}", 32), synth(f"ed25519-seed/{label}", 32)

    def pubs(xs, es):
        return h(xwing_keygen_derand(xs)[1]), h(ed25519_pk(es))

    # Positive: generate (draw order: X-Wing seed, Ed25519 seed) + bundle_kek.
    for label, epoch in (("recipient-1", 1), ("rotated", 2)):
        xs, es = seeds(label)
        kek = synth(f"kek/{label}", 32)
        nonce = synth(f"bundle-kek-nonce/{label}", 24)
        pt = bytes([FMT_V1]) + xs + es
        ad = ad_kek(acct, epoch, kp)
        blob = xchacha_seal(kek, nonce, pt, ad)
        assert len(blob) == 105 and xchacha_open(kek, blob, ad) == pt
        xpk, epk = pubs(xs, es)
        out.append(vec(
            f"generate-and-seal-kek-epoch-{epoch}",
            {"kind": "generate-kek", "kek": h(kek), "account_id": h(acct), "user_key_epoch": epoch,
             "kdf_params": h(kp)},
            rng=[xs, es, nonce],
            expected={"xwing_seed": h(xs), "ed25519_seed": h(es), "plaintext": h(pt), "ad": h(ad),
                      "blob": h(blob), "xwing_pk": xpk, "ed25519_pk": epk},
            comment="draws: X-Wing seed (32), Ed25519 seed (32), nonce (24)",
        ))

    # Positive: bundle_recovery.
    xs, es = seeds("recipient-1")
    pt = bytes([FMT_V1]) + xs + es
    xpk, epk = pubs(xs, es)
    for epoch, gen in ((1, 1), (2, 3)):
        rwk = synth(f"recovery-wrap-key/{gen}", 32)
        nonce = synth(f"bundle-recovery-nonce/{epoch}-{gen}", 24)
        ad = ad_recovery(acct, epoch, gen)
        blob = xchacha_seal(rwk, nonce, pt, ad)
        out.append(vec(
            f"seal-recovery-epoch-{epoch}-gen-{gen}",
            {"kind": "seal-recovery", "xwing_seed": h(xs), "ed25519_seed": h(es), "recovery_wrap_key": h(rwk),
             "account_id": h(acct), "user_key_epoch": epoch, "recovery_gen": gen},
            rng=[nonce],
            expected={"plaintext": h(pt), "ad": h(ad), "blob": h(blob), "xwing_pk": xpk, "ed25519_pk": epk},
        ))

    # Negative cases on open (blob made with the right context, opened with a wrong one).
    kek = synth("kek/recipient-1", 32)
    good_ad = ad_kek(acct, 1, kp)
    good = xchacha_seal(kek, synth("bundle-kek-nonce/recipient-1", 24), pt, good_ad)

    def kek_open(name, blob, error, comment=None, **over):
        d = {"kind": "open-kek", "blob": h(blob), "kek": h(kek), "account_id": h(acct), "user_key_epoch": 1,
             "kdf_params": h(kp)}
        d.update(over)
        out.append(vec(name, d, error=error, comment=comment))

    kek_open("kek-wrong-kdf-params-m", good, "bundle_open_failed",
             kdf_params=h(kdf_params(32768, 3, 1, synth("kdf-salt/1", 16))),
             comment="server lied about m_kib: KdfParams are bound into the AD")
    kek_open("kek-wrong-kdf-params-t", good, "bundle_open_failed",
             kdf_params=h(kdf_params(65536, 2, 1, synth("kdf-salt/1", 16))))
    kek_open("kek-wrong-kdf-params-salt", good, "bundle_open_failed",
             kdf_params=h(kdf_params(65536, 3, 1, synth("kdf-salt/2", 16))))
    kek_open("kek-wrong-epoch", good, "bundle_open_failed", user_key_epoch=2)
    kek_open("kek-wrong-account-id", good, "bundle_open_failed", account_id=h(synth("account-id/other", 16)))
    kek_open("kek-wrong-key", good, "bundle_open_failed", kek=h(synth("kek/other", 32)))
    flip = bytearray(good); flip[30] ^= 0x01
    kek_open("kek-ciphertext-bitflip", bytes(flip), "bundle_open_failed")
    flip = bytearray(good); flip[3] ^= 0x01
    kek_open("kek-nonce-bitflip", bytes(flip), "bundle_open_failed")
    kek_open("kek-truncated", good[:-1], "bundle_malformed")
    kek_open("kek-extended", good + b"\x00", "bundle_malformed")
    kek_open("kek-epoch-zero", good, "invalid_epoch", user_key_epoch=0,
             comment="user_key_epoch starts at 1 (crypto.md §3.2)")
    # A correctly encrypted plaintext with another format byte.
    bad_fmt = bytes([0x02]) + xs + es
    kek_open("kek-unsupported-format-byte", xchacha_seal(kek, synth("bundle-kek-nonce/fmt", 24), bad_fmt, good_ad),
             "unsupported_format")
    # The recovery copy offered as the KEK copy (same key bytes, other tag): domain separation.
    rwk_as_kek = kek
    rec_blob = xchacha_seal(rwk_as_kek, synth("bundle-recovery-nonce/swap", 24), pt, ad_recovery(acct, 1, 1))
    kek_open("kek-given-recovery-copy", rec_blob, "bundle_open_failed",
             comment="a bundle_recovery blob under the same key bytes does not open as bundle_kek")

    rwk = synth("recovery-wrap-key/1", 32)
    good_r = xchacha_seal(rwk, synth("bundle-recovery-nonce/1-1", 24), pt, ad_recovery(acct, 1, 1))

    def rec_open(name, blob, error, comment=None, **over):
        d = {"kind": "open-recovery", "blob": h(blob), "recovery_wrap_key": h(rwk), "account_id": h(acct),
             "user_key_epoch": 1, "recovery_gen": 1}
        d.update(over)
        out.append(vec(name, d, error=error, comment=comment))

    rec_open("recovery-wrong-recovery-gen", good_r, "bundle_open_failed", recovery_gen=2)
    rec_open("recovery-wrong-epoch", good_r, "bundle_open_failed", user_key_epoch=2)
    rec_open("recovery-wrong-account-id", good_r, "bundle_open_failed", account_id=h(synth("account-id/other", 16)))
    rec_open("recovery-wrong-key", good_r, "bundle_open_failed", recovery_wrap_key=h(synth("recovery-wrap-key/9", 32)))
    rec_open("recovery-given-kek-copy", xchacha_seal(rwk, synth("n/swap2", 24), pt, ad_kek(acct, 1, kp)),
             "bundle_open_failed")
    rec_open("recovery-truncated", good_r[:40], "bundle_malformed")
    rec_open("recovery-gen-zero", good_r, "invalid_epoch", recovery_gen=0,
             comment="recovery_gen starts at 1 (api.md sign-up)")

    # Negative cases on seal.
    out.append(vec("seal-kek-epoch-zero",
                   {"kind": "seal-kek", "xwing_seed": h(xs), "ed25519_seed": h(es), "kek": h(kek),
                    "account_id": h(acct), "user_key_epoch": 0, "kdf_params": h(kp)},
                   error="invalid_epoch", comment="refused before any randomness is drawn"))
    out.append(vec("seal-recovery-gen-zero",
                   {"kind": "seal-recovery", "xwing_seed": h(xs), "ed25519_seed": h(es), "recovery_wrap_key": h(rwk),
                    "account_id": h(acct), "user_key_epoch": 1, "recovery_gen": 0},
                   error="invalid_epoch"))
    return {
        "construction": "bundle",
        "spec": "crypto.md §3.2",
        "version": 1,
        "source": "tests/vectors/gen/keys_gen.py (independent Python: PyNaCl XChaCha20-Poly1305, cryptography Ed25519, kyber-py + cryptography X-Wing)",
        "vectors": out,
    }


def write(name, doc):
    path = os.path.join(OUT_DIR, f"{name}.json")
    with open(path, "w") as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print(f"wrote {path} ({len(doc['vectors'])} vectors)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--xwing-draft", help="local copy of the X-Wing draft's spec/test-vectors.json")
    ap.add_argument("--hpke-pq", help="local copy of hpkewg/hpke-pq@6433c8f test-vectors.json")
    args = ap.parse_args()

    xwing_tvs = load_pinned(args.xwing_draft, XWING_DRAFT_URL, XWING_DRAFT_SHA256)
    pq_tv = pick_suite_vector(load_pinned(args.hpke_pq, HPKE_PQ_URL, HPKE_PQ_SHA256))
    self_test_xwing_draft(xwing_tvs)
    self_test_hpke_pq(pq_tv)
    print("self-test against the X-Wing draft and HPKE-PQ vectors: ok")

    write("hpke", build_hpke(xwing_tvs, pq_tv))
    write("bundle", build_bundle())


if __name__ == "__main__":
    main()
