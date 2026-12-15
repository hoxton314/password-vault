#!/usr/bin/env python3
"""Generator for tests/vectors/{device,web-bundle,ed25519}.json (crypto.md §8.1-§8.3, §16, §13).

Independent of the Rust code under test: byte layouts are re-implemented here from the spec text,
and every expected value comes from
  - RFC 8032 §7.1 (device_rfc8032_7_1.json, transcribed from the RFC) for the Ed25519 KATs,
    cross-checked against pyca/cryptography (OpenSSL) before use,
  - pyca/cryptography for Ed25519 and ECDSA P-256 (RFC 6979 deterministic) signatures,
  - PyNaCl (libsodium) for XChaCha20-Poly1305,
  - hashlib for SHA-256 / SHA-512,
  - a small pure-Python port of the RFC 8032 §6 reference arithmetic, used only to *build* the
    non-canonical / small-order negative cases and to show which lax rule each one would pass.

All keys, ids and data are synthetic. Run from anywhere:

    python3 -m venv venv && venv/bin/pip install cryptography pynacl
    venv/bin/python -I crates/pvault-core/tests/vectors/gen/device_vectors.py

It rewrites the three JSON files next to this directory. Output is deterministic.
"""

import hashlib
import json
import pathlib
import struct

import nacl.bindings
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE.parent


def h(b: bytes) -> str:
    return b.hex()


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def synth(label: str, n: int = 32) -> bytes:
    """Synthetic bytes: SHA-256 of a label, truncated."""
    return sha256(b"pvault synthetic test data: " + label.encode())[:n]


def tag(name: str) -> bytes:
    return name.encode("ascii") + b"\0"


def u32(n: int) -> bytes:
    return struct.pack(">I", n)


def u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def var(b: bytes) -> bytes:
    return u32(len(b)) + b


# --------------------------------------------------------------------------------------------------
# Ed25519 reference arithmetic (port of RFC 8032 §6), for crafting negative cases only.

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def point_add(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % P
    B = (a[1] + a[0]) * (b[1] + b[0]) % P
    C = 2 * a[3] * b[3] * D % P
    Dd = 2 * a[2] * b[2] % P
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G * H % P, F * G % P, E * H % P)


def point_mul(s, pt):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = point_add(q, pt)
        pt = point_add(pt, pt)
        s >>= 1
    return q


def point_equal(a, b):
    if (a[0] * b[2] - b[0] * a[2]) % P != 0:
        return False
    return (a[1] * b[2] - b[1] * a[2]) % P == 0


def recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P)
    if x2 % P == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


G_Y = 4 * pow(5, P - 2, P) % P
G = (recover_x(G_Y, 0), G_Y, 1, recover_x(G_Y, 0) * G_Y % P)
IDENTITY = (0, 1, 1, 0)


def compress(pt):
    zinv = pow(pt[2], P - 2, P)
    x, y = pt[0] * zinv % P, pt[1] * zinv % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def decompress_lax(s: bytes):
    """Like the RFC decoder but reducing y mod p (what lax decoders do)."""
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y = (y & ((1 << 255) - 1)) % P
    x = recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def is_small_order(pt):
    return point_equal(point_mul(8, pt), IDENTITY)


def secret_scalar(seed: bytes) -> int:
    hh = hashlib.sha512(seed).digest()
    a = int.from_bytes(hh[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def challenge_k(r: bytes, a: bytes, m: bytes) -> int:
    return int.from_bytes(hashlib.sha512(r + a + m).digest(), "little") % L


def lax_cofactorless(pk: bytes, m: bytes, sig: bytes) -> bool:
    """[S]B == R + [k]A with points decoded laxly and S unchecked."""
    A, R = decompress_lax(pk), decompress_lax(sig[:32])
    if A is None or R is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    k = challenge_k(sig[:32], pk, m)
    return point_equal(point_mul(s, G), point_add(R, point_mul(k, A)))


def lax_cofactored(pk: bytes, m: bytes, sig: bytes) -> bool:
    A, R = decompress_lax(pk), decompress_lax(sig[:32])
    if A is None or R is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    k = challenge_k(sig[:32], pk, m)
    lhs = point_mul(8, point_mul(s, G))
    rhs = point_mul(8, point_add(R, point_mul(k, A)))
    return point_equal(lhs, rhs)


# sanity of the port
assert compress(G).hex() == "5866666666666666666666666666666666666666666666666666666666666666"
assert point_equal(point_mul(L, G), IDENTITY)


# --------------------------------------------------------------------------------------------------
# pyca/cryptography wrappers


def ed_pub(seed: bytes) -> bytes:
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()


def ed_sign(seed: bytes, msg: bytes) -> bytes:
    sig = ed25519.Ed25519PrivateKey.from_private_bytes(seed).sign(msg)
    ed25519.Ed25519PublicKey.from_public_bytes(ed_pub(seed)).verify(sig, msg)
    return sig


N256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def p256_key(label: str):
    d = int.from_bytes(synth(label), "big") % (N256 - 1) + 1
    return ec.derive_private_key(d, ec.SECP256R1())


def p256_pub(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def p256_sign(key, msg: bytes) -> bytes:
    """RFC 6979 deterministic ECDSA/SHA-256, converted from DER to P1363 r ‖ s, low-S."""
    der = key.sign(msg, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    r, s = decode_dss_signature(der)
    if s > N256 // 2:
        s = N256 - s
    key.public_key().verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def p256_verifies(pub: bytes, msg: bytes, sig: bytes) -> bool:
    """Plain ECDSA verification (accepts high S), via OpenSSL."""
    pk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub)
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    try:
        pk.verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def xchacha_seal(key: bytes, nonce: bytes, pt: bytes, ad: bytes) -> bytes:
    return nonce + nacl.bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(pt, ad, nonce, key)


# --------------------------------------------------------------------------------------------------
# Common vector plumbing


def vec(name, inputs, expected=None, error=None, rng=None, comment=None):
    assert (expected is None) != (error is None), name
    v = {"name": name}
    if comment:
        v["comment"] = comment
    v["inputs"] = inputs
    v["rng"] = [h(r) for r in (rng or [])]
    v["expected"] = expected
    v["error"] = error
    return v


def write(stem, spec, source, vectors):
    names = [v["name"] for v in vectors]
    assert len(names) == len(set(names)), stem
    doc = {
        "construction": stem,
        "spec": spec,
        "version": 1,
        "source": source,
        "vectors": vectors,
    }
    (OUT / f"{stem}.json").write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")


GEN = "tests/vectors/gen/device_vectors.py"

# ==================================================================================================
# ed25519.json
# ==================================================================================================


def ed25519_vectors():
    out = []
    rfc = json.loads((HERE / "device_rfc8032_7_1.json").read_text())
    for t in rfc["tests"]:
        sk, pk, msg, sig = (bytes.fromhex(t[k]) for k in ("secret_key", "public_key", "message", "signature"))
        # cross-check the transcription against OpenSSL
        assert ed_pub(sk) == pk, t["name"]
        assert ed_sign(sk, msg) == sig, t["name"]
        assert lax_cofactorless(pk, msg, sig)
        out.append(
            vec(
                "rfc8032 " + t["name"].lower(),
                {"kind": "sign", "secret_key": h(sk), "message": h(msg)},
                expected={"public_key": h(pk), "signature": h(sig)},
                comment="RFC 8032 §7.1",
            )
        )

    t1 = rfc["tests"][0]
    sk = bytes.fromhex(t1["secret_key"])
    pk = bytes.fromhex(t1["public_key"])
    a = secret_scalar(sk)
    msg = b"pvault synthetic message"
    good = ed_sign(sk, msg)

    def verify_case(name, pub, m, sig, error, lax, comment):
        out.append(
            vec(
                name,
                {
                    "kind": "verify",
                    "public_key": h(pub),
                    "message": h(m),
                    "signature": h(sig),
                    "lax_accepts": lax,
                },
                error=error,
                comment=comment,
            )
        )

    out.append(
        vec(
            "verify valid",
            {"kind": "verify", "public_key": h(pk), "message": h(msg), "signature": h(good), "lax_accepts": True},
            expected={"valid": True},
            comment="RFC 8032 TEST 1 key over a synthetic message (signature from OpenSSL)",
        )
    )

    # Malleable S: S + L has the same value mod L.
    s = int.from_bytes(good[32:], "little")
    mall = good[:32] + (s + L).to_bytes(32, "little")
    assert lax_cofactorless(pk, msg, mall)
    verify_case(
        "malleable s plus l", pk, msg, mall, "signature_non_canonical", False,
        "S + L: equal mod L, so a verifier without the S < L check accepts it",
    )
    s_eq_l = good[:32] + L.to_bytes(32, "little")
    verify_case("s equal to l", pk, msg, s_eq_l, "signature_non_canonical", False, "S = L, the first non-canonical scalar")

    # Small-order R: R = identity, S = k·a. Passes the cofactorless equation: [S]B = [k]A = R + [k]A.
    r_id = compress(IDENTITY)
    k = challenge_k(r_id, pk, msg)
    forged = r_id + (k * a % L).to_bytes(32, "little")
    assert lax_cofactorless(pk, msg, forged)
    verify_case(
        "small order r identity", pk, msg, forged, "signature_small_order_r", True,
        "R = identity, S = k·a: satisfies [S]B = R + [k]A; only the small-order R check refuses it",
    )

    # Small-order R of order 8, S = k·a: passes the cofactored equation only.
    t8 = bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
    T8 = decompress_lax(t8)
    assert T8 is not None and compress(T8) == t8
    assert point_equal(point_mul(8, T8), IDENTITY) and not point_equal(point_mul(4, T8), IDENTITY)
    k = challenge_k(t8, pk, msg)
    forged8 = t8 + (k * a % L).to_bytes(32, "little")
    assert lax_cofactored(pk, msg, forged8) and not lax_cofactorless(pk, msg, forged8)
    verify_case(
        "small order r order 8", pk, msg, forged8, "signature_small_order_r", False,
        "R of order 8, S = k·a: valid under cofactored verification ([8][S]B = [8]R + [8][k]A)",
    )

    # Non-canonical R: the identity encoded with y = 1 + p.
    r_nc = (1 + P).to_bytes(32, "little")
    assert decompress_lax(r_nc) is not None and compress(decompress_lax(r_nc)) != r_nc
    k = challenge_k(r_nc, pk, msg)
    forged_nc = r_nc + (k * a % L).to_bytes(32, "little")
    assert lax_cofactorless(pk, msg, forged_nc)
    verify_case(
        "non canonical r", pk, msg, forged_nc, "signature_non_canonical", False,
        "R = identity encoded as y = 1 + p; passes [S]B = R + [k]A if R is decoded laxly",
    )

    # R that is not a curve point.
    y = 2
    while recover_x(y, 0) is not None:
        y += 1
    r_bad = y.to_bytes(32, "little")
    verify_case(
        "r not on curve", pk, msg, r_bad + good[32:], "signature_invalid", False,
        f"R encodes y = {y}, which has no x on the curve",
    )

    verify_case("wrong message", pk, msg + b"!", good, "signature_invalid", False, "valid signature, other message")
    flipped = bytearray(good)
    flipped[40] ^= 0x01
    verify_case("flipped s bit", pk, msg, bytes(flipped), "signature_invalid", False, "one bit of S flipped")

    # Small-order A: identity key; R = identity, S = 0 verifies every message under lax rules.
    a_id = compress(IDENTITY)
    sig0 = r_id + bytes(32)
    assert lax_cofactorless(a_id, msg, sig0)
    verify_case(
        "small order public key", a_id, msg, sig0, "weak_public_key", True,
        "A = identity, R = identity, S = 0: 'verifies' any message without the weak-key check",
    )

    # Non-canonical A: a valid, non-small-order point with y < 19, encoded as y + p.
    y = 2
    while True:
        x = recover_x(y, 0)
        if x is not None and not is_small_order((x, y, 1, x * y % P)):
            break
        y += 1
    a_nc = (y + P).to_bytes(32, "little")
    verify_case(
        "non canonical public key", a_nc, msg, good, "non_canonical_public_key", False,
        f"A has y = {y}, encoded as y + p",
    )

    y = 2
    while recover_x(y, 0) is not None:
        y += 1
    verify_case(
        "public key not on curve", y.to_bytes(32, "little"), msg, good, "invalid_public_key", False,
        f"A encodes y = {y}, which has no x on the curve",
    )
    return out


# ==================================================================================================
# device.json
# ==================================================================================================

ACCOUNT = synth("account_id", 16)
DEVICE = synth("device_id", 16)
OTHER_DEVICE = synth("other device_id", 16)
RECOVERY = synth("recovery_id", 16)
APPROVAL = synth("approval_id", 16)
ACTION = synth("action_id", 16)
VAULT = synth("vault_id", 16)
CREDENTIAL = synth("webauthn credential id", 32) + synth("credential id tail", 16)
AUTH_KEY = synth("auth_key")
OTHER_AUTH_KEY = synth("another auth_key")
ED_SEED = synth("device ed25519 seed")
P256 = p256_key("device p256 key")
P256_PUB = p256_pub(P256)
ED_PUB = ed_pub(ED_SEED)

PURPOSES = {"login": 1, "unlock": 2, "refresh": 3, "enrol": 4, "signup": 5, "recover": 6, "op": 7}
BINDS_AUTH_KEY = {"login", "signup", "recover"}
OPS = {
    1: ("revoke", OTHER_DEVICE),
    2: ("security-keys begin", b""),
    3: ("security-keys finish", b""),
    4: ("security-keys delete", CREDENTIAL),
    5: ("account password", b""),
    6: ("account recovery-kit", b""),
    7: ("account policy", b""),
    8: ("account commit", b""),
    9: ("account rotate-keys", b""),
    10: ("recover cancel", RECOVERY),
    11: ("device key", DEVICE),
    12: ("approval approve", APPROVAL),
    13: ("action cancel", ACTION),
    14: ("approval deny", APPROVAL),
    15: ("approval key", DEVICE),
    16: ("account reanchor", VAULT),
    17: ("device attest", DEVICE),
}


def login_msg(alg, purpose, challenge, auth_key_hash):
    return (
        tag("pvault/v1/device-login")
        + bytes([alg, PURPOSES[purpose]])
        + challenge
        + ACCOUNT
        + DEVICE
        + auth_key_hash
    )


def op_msg(alg, op, challenge, target, body, device=DEVICE):
    return (
        tag("pvault/v1/device-op")
        + bytes([alg, op])
        + challenge
        + ACCOUNT
        + device
        + var(target)
        + sha256(body)
    )


def key_change_msg(new_alg, challenge, old_alg, old_pk, new_pk, device=DEVICE):
    """crypto.md §25 (D74): the new device key's proof of possession."""
    return (
        tag("pvault/v1/device-key-change")
        + bytes([new_alg])
        + challenge
        + ACCOUNT
        + device
        + bytes([old_alg])
        + sha256(old_pk)
        + var(new_pk)
    )


def akh(purpose, auth_key):
    return sha256(auth_key) if purpose in BINDS_AUTH_KEY else bytes(32)


def device_vectors():
    out = []

    # --- device-login, every purpose, both algorithms ---
    login_sigs = {}
    for purpose in ("login", "unlock", "refresh", "enrol", "signup", "recover"):
        challenge = synth(f"challenge {purpose}")
        inputs = {
            "kind": "device-login",
            "purpose": purpose,
            "challenge": h(challenge),
            "account_id": h(ACCOUNT),
            "device_id": h(DEVICE),
        }
        if purpose in BINDS_AUTH_KEY:
            inputs["auth_key"] = h(AUTH_KEY)
        hsh = akh(purpose, AUTH_KEY)

        m = login_msg(1, purpose, challenge, hsh)
        sig = ed_sign(ED_SEED, m)
        login_sigs[(1, purpose)] = (challenge, sig)
        out.append(
            vec(
                f"login {purpose} ed25519",
                dict(inputs, sign_alg=1, seed=h(ED_SEED)),
                expected={"auth_key_hash": h(hsh), "message": h(m), "public_key": h(ED_PUB), "signature": h(sig)},
            )
        )

        m = login_msg(2, purpose, challenge, hsh)
        sig = p256_sign(P256, m)
        login_sigs[(2, purpose)] = (challenge, sig)
        out.append(
            vec(
                f"login {purpose} p256",
                dict(inputs, sign_alg=2, public_key=h(P256_PUB)),
                expected={"auth_key_hash": h(hsh), "message": h(m), "signature": h(sig)},
                comment="P-256 signature: OpenSSL RFC 6979, DER converted to P1363 and low-S",
            )
        )

    # --- device-op, every op code (Ed25519), and P-256 for the targeted ones and one untargeted ---
    op_sigs = {}
    for op, (label, target) in OPS.items():
        challenge = synth(f"op challenge {op}")
        body = json.dumps({"synthetic": label, "n": op}, separators=(",", ":")).encode()
        inputs = {
            "kind": "device-op",
            "op_code": op,
            "challenge": h(challenge),
            "account_id": h(ACCOUNT),
            "device_id": h(DEVICE),
            "target": h(target),
            "body": h(body),
        }
        m = op_msg(1, op, challenge, target, body)
        sig = ed_sign(ED_SEED, m)
        op_sigs[(1, op)] = (challenge, body, sig)
        out.append(
            vec(
                f"op {op:#04x} {label} ed25519",
                dict(inputs, sign_alg=1, seed=h(ED_SEED)),
                expected={"body_hash": h(sha256(body)), "message": h(m), "public_key": h(ED_PUB), "signature": h(sig)},
            )
        )
        if op in (1, 4, 5, 10):
            m = op_msg(2, op, challenge, target, body)
            sig = p256_sign(P256, m)
            op_sigs[(2, op)] = (challenge, body, sig)
            out.append(
                vec(
                    f"op {op:#04x} {label} p256",
                    dict(inputs, sign_alg=2, public_key=h(P256_PUB)),
                    expected={"body_hash": h(sha256(body)), "message": h(m), "signature": h(sig)},
                )
            )

    # Self-revoke (sign-out, D54): target = the signing device.
    challenge = synth("op challenge self revoke")
    body = b"{}"
    m = op_msg(1, 1, challenge, DEVICE, body)
    out.append(
        vec(
            "op 0x01 revoke self ed25519",
            {
                "kind": "device-op", "op_code": 1, "challenge": h(challenge), "account_id": h(ACCOUNT),
                "device_id": h(DEVICE), "target": h(DEVICE), "body": h(body), "sign_alg": 1, "seed": h(ED_SEED),
            },
            expected={"body_hash": h(sha256(body)), "message": h(m), "public_key": h(ED_PUB), "signature": h(ed_sign(ED_SEED, m))},
            comment="sign-out: target is the caller's own device_id",
        )
    )

    # --- negative device-login verification ---
    def login_verify(name, error, key_alg, pub, sign_alg, purpose, challenge, sig, auth_key=None, comment=None):
        inputs = {
            "kind": "device-login-verify",
            "key_alg": key_alg,
            "public_key": h(pub),
            "sign_alg": sign_alg,
            "purpose": purpose,
            "challenge": h(challenge),
            "account_id": h(ACCOUNT),
            "device_id": h(DEVICE),
            "signature": h(sig),
        }
        if auth_key is not None:
            inputs["auth_key"] = h(auth_key)
        out.append(vec(name, inputs, error=error, comment=comment))

    for alg, pub in ((1, ED_PUB), (2, P256_PUB)):
        an = "ed25519" if alg == 1 else "p256"
        ch, sig = login_sigs[(alg, "refresh")]
        login_verify(
            f"replay refresh as unlock {an}", "signature_invalid", alg, pub, alg, "unlock", ch, sig,
            comment="signature made for purpose refresh, checked against a challenge stored as unlock",
        )
        ch, sig = login_sigs[(alg, "enrol")]
        login_verify(
            f"replay enrol as refresh {an}", "signature_invalid", alg, pub, alg, "refresh", ch, sig,
        )
        ch, sig = login_sigs[(alg, "login")]
        login_verify(
            f"login with another auth_key {an}", "signature_invalid", alg, pub, alg, "login", ch, sig,
            auth_key=OTHER_AUTH_KEY, comment="auth_key_hash binds the auth_key sent in the same request",
        )
        login_verify(
            f"replay login as signup {an}", "signature_invalid", alg, pub, alg, "signup", ch, sig,
            auth_key=AUTH_KEY,
        )

    # High-S P-256.
    ch, sig = login_sigs[(2, "unlock")]
    r, s = sig[:32], int.from_bytes(sig[32:], "big")
    high = r + (N256 - s).to_bytes(32, "big")
    assert p256_verifies(P256_PUB, login_msg(2, "unlock", ch, bytes(32)), high)
    login_verify(
        "p256 high s", "signature_high_s", 2, P256_PUB, 2, "unlock", ch, high,
        comment="n - s: valid ECDSA (OpenSSL accepts it), refused because only low-S is allowed",
    )
    login_verify("p256 r zero", "signature_malformed", 2, P256_PUB, 2, "unlock", ch, bytes(32) + sig[32:])
    login_verify(
        "p256 s equal to n", "signature_malformed", 2, P256_PUB, 2, "unlock", ch, r + N256.to_bytes(32, "big"),
    )
    login_verify("p256 short signature", "signature_malformed", 2, P256_PUB, 2, "unlock", ch, sig[:63])

    # sign_alg mismatch: Ed25519 key registered, message claims P-256.
    ch, sig = login_sigs[(1, "unlock")]
    login_verify(
        "sign_alg mismatch", "sign_alg_mismatch", 1, ED_PUB, 2, "unlock", ch, sig,
        comment="the stored key is Ed25519 (sign_alg 1); the expected message says sign_alg 2",
    )
    # sign_alg byte is signed: a P-256 signature over the message with sign_alg = 1.
    ch = synth("challenge unlock")
    wrong_alg_sig = p256_sign(P256, login_msg(1, "unlock", ch, bytes(32)))
    login_verify(
        "p256 signature over sign_alg 1", "signature_invalid", 2, P256_PUB, 2, "unlock", ch, wrong_alg_sig,
        comment="the P-256 key signed a message whose sign_alg byte is 0x01",
    )

    # auth_key binding rules (CR-11).
    ch, sig = login_sigs[(1, "unlock")]
    login_verify(
        "unlock with auth_key", "auth_key_binding", 1, ED_PUB, 1, "unlock", ch, sig, auth_key=AUTH_KEY,
        comment="unlock signs 32 zero bytes; an auth_key must not be bound",
    )
    ch, sig = login_sigs[(1, "login")]
    login_verify(
        "login without auth_key", "auth_key_binding", 1, ED_PUB, 1, "login", ch, sig,
        comment="login signs SHA-256(auth_key) of the same request",
    )
    login_verify(
        "device-login with purpose op", "purpose_mismatch", 1, ED_PUB, 1, "op", ch, sig,
        comment="purpose op signs device-op messages only",
    )
    # Key encodings.
    login_verify("p256 compressed public key", "invalid_public_key", 2, bytes([2 + (P256_PUB[64] & 1)]) + P256_PUB[1:33], 2, "unlock", ch, sig)
    off = bytearray(P256_PUB)
    off[64] ^= 1
    login_verify("p256 public key off curve", "invalid_public_key", 2, bytes(off), 2, "unlock", ch, sig)
    login_verify("p256 key registered as ed25519", "invalid_public_key", 1, P256_PUB, 1, "unlock", ch, sig)
    # Malleable Ed25519 device signature.
    ch, sig = login_sigs[(1, "unlock")]
    mall = sig[:32] + (int.from_bytes(sig[32:], "little") + L).to_bytes(32, "little")
    login_verify("ed25519 malleable s", "signature_non_canonical", 1, ED_PUB, 1, "unlock", ch, mall)

    # --- negative device-op verification ---
    def op_verify(name, error, key_alg, pub, sign_alg, op, challenge, target, body, sig, comment=None):
        out.append(
            vec(
                name,
                {
                    "kind": "device-op-verify",
                    "key_alg": key_alg,
                    "public_key": h(pub),
                    "sign_alg": sign_alg,
                    "op_code": op,
                    "challenge": h(challenge),
                    "account_id": h(ACCOUNT),
                    "device_id": h(DEVICE),
                    "target": h(target),
                    "body": h(body),
                    "signature": h(sig),
                },
                error=error,
                comment=comment,
            )
        )

    for alg, pub in ((1, ED_PUB), (2, P256_PUB)):
        an = "ed25519" if alg == 1 else "p256"
        ch, body, sig = op_sigs[(alg, 5)]
        op_verify(
            f"replay password change as rotate-keys {an}", "signature_invalid", alg, pub, alg, 9, ch, b"", body, sig,
            comment="signature for op 0x05 checked on the 0x09 route",
        )
        ch, body, sig = op_sigs[(alg, 1)]
        op_verify(
            f"replay revoke on another target {an}", "signature_invalid", alg, pub, alg, 1, ch, synth("third device", 16), body, sig,
            comment="revoke signed for one device_id, presented for another",
        )
        op_verify(
            f"revoke with another body {an}", "signature_invalid", alg, pub, alg, 1, ch, OTHER_DEVICE, body + b" ", sig,
            comment="SHA-256 of the exact request body is signed",
        )
        ch, body, sig = op_sigs[(alg, 4)]
        op_verify(
            f"replay key delete as recovery cancel {an}", "signature_invalid", alg, pub, alg, 10, ch, RECOVERY, body, sig,
        )
    ch, body, sig = op_sigs[(1, 1)]
    op_verify("revoke target too short", "target_mismatch", 1, ED_PUB, 1, 1, ch, OTHER_DEVICE[:15], body, sig)
    op_verify("password change with a target", "target_mismatch", 1, ED_PUB, 1, 5, ch, OTHER_DEVICE, body, sig)
    op_verify("key delete with empty credential", "target_mismatch", 1, ED_PUB, 1, 4, ch, b"", body, sig)
    op_verify("unknown op code", "unknown_op_code", 1, ED_PUB, 1, 18, ch, b"", body, sig)
    op_verify("approve with a device target", "signature_invalid", 1, ED_PUB, 1, 12, ch, OTHER_DEVICE, body, sig,
              comment="a revoke signature presented on the 0x0C route (16 B target fits, the op differs)")
    op_verify("cancel without a target", "target_mismatch", 1, ED_PUB, 1, 13, ch, b"", body, sig)
    op_verify("device key with another device", "signature_invalid", 1, ED_PUB, 1, 11, ch, OTHER_DEVICE, body, sig,
              comment="a revoke signature presented on the 0x0B route")
    op_verify("op sign_alg mismatch", "sign_alg_mismatch", 2, P256_PUB, 1, 1, ch, OTHER_DEVICE, body, sig)

    # --- device key change (crypto.md §25, D74): the new P-256 key signs, the old one is named ---
    challenge = synth("op challenge device key change")
    m = key_change_msg(2, challenge, 1, ED_PUB, P256_PUB)
    kc_sig = p256_sign(P256, m)
    kc_inputs = {
        "kind": "device-key-change",
        "new_sign_alg": 2,
        "new_public_key": h(P256_PUB),
        "challenge": h(challenge),
        "account_id": h(ACCOUNT),
        "device_id": h(DEVICE),
        "old_sign_alg": 1,
        "old_public_key": h(ED_PUB),
    }
    out.append(
        vec(
            "device key change ed25519 to p256",
            kc_inputs,
            expected={"message": h(m), "signature": h(kc_sig)},
        )
    )

    def kc_verify(name, error, sig, **over):
        inputs = dict(kc_inputs, kind="device-key-change-verify", signature=h(sig))
        inputs.update(over)
        out.append(vec(name, inputs, error=error))

    kc_verify("device key change other challenge", "signature_invalid", kc_sig,
              challenge=h(synth("another challenge")))
    kc_verify("device key change other device", "signature_invalid", kc_sig, device_id=h(OTHER_DEVICE))
    kc_verify("device key change other old key", "signature_invalid", kc_sig,
              old_public_key=h(ed_pub(synth("another ed25519 seed"))))
    old_sig = ed_sign(ED_SEED, m)
    high = int.from_bytes(old_sig[32:], "big") > N256 // 2
    kc_verify("device key change signed by the old key", "signature_high_s" if high else "signature_invalid",
              old_sig, comment="an Ed25519 signature is no proof for the new P-256 key")

    # --- local unlock blob (§8.3) ---
    kek = synth("kek")
    kdf_params = bytes([1]) + u32(65536) + u32(3) + u32(1) + synth("kdf salt", 16)
    assert len(kdf_params) == 29
    boot_id = synth("boot_id", 16)
    not_after = 1_800_000_000_000
    epoch = 3
    wrap_key = synth("local wrap key")
    nonce = synth("local blob nonce", 24)
    platform_wrap = synth("platform wrap a") + synth("platform wrap b", 17)  # opaque, synthetic

    def local_ad(acct, dev, ep, kp, bid, na):
        return tag("pvault/v1/local-unlock") + acct + dev + u32(ep) + sha256(kp) + bid + u64(na)

    ad = local_ad(ACCOUNT, DEVICE, epoch, kdf_params, boot_id, not_after)
    blob = xchacha_seal(wrap_key, nonce, kek, ad)
    stored = blob + platform_wrap + boot_id + u64(not_after)
    ctx = {
        "account_id": h(ACCOUNT), "device_id": h(DEVICE), "user_key_epoch": epoch, "kdf_params": h(kdf_params),
    }
    out.append(
        vec(
            "local blob seal",
            dict(ctx, kind="local-blob", kek=h(kek), boot_id=h(boot_id), not_after_ms=not_after,
                 platform_wrap=h(platform_wrap), now_ms=not_after - 86_400_000),
            rng=[wrap_key, nonce],
            expected={"ad": h(ad), "local_wrap_key": h(wrap_key), "local_blob": h(blob), "stored": h(stored)},
            comment="rng order: LocalWrapKey (32), nonce (24)",
        )
    )

    def local_open(name, st, cur_boot, now, error=None, expected=None, c=None, key=wrap_key, comment=None):
        inputs = dict(c or ctx, kind="local-blob-open", stored=h(st), local_wrap_key=h(key),
                      current_boot_id=h(cur_boot), now_ms=now)
        out.append(vec(name, inputs, expected=expected, error=error, comment=comment))

    local_open("local blob open at not_after", stored, boot_id, not_after, expected={"kek": h(kek)},
               comment="valid up to and including not_after_ms")
    local_open("local blob stale boot_id", stored, synth("next boot", 16), not_after - 1, error="stale_boot_id",
               comment="the device rebooted: delete unread")
    local_open("local blob past not_after", stored, boot_id, not_after + 1, error="expired")
    local_open("local blob wrong epoch", stored, boot_id, not_after - 1, error="decrypt_failed",
               c=dict(ctx, user_key_epoch=epoch + 1))
    other_kdf = bytes([1]) + u32(131072) + u32(3) + u32(1) + synth("kdf salt", 16)
    local_open("local blob other kdf params", stored, boot_id, not_after - 1, error="decrypt_failed",
               c=dict(ctx, kdf_params=h(other_kdf)))
    local_open("local blob other device", stored, boot_id, not_after - 1, error="decrypt_failed",
               c=dict(ctx, device_id=h(OTHER_DEVICE)))
    local_open("local blob wrong wrap key", stored, boot_id, not_after - 1, error="decrypt_failed",
               key=synth("not the wrap key"))
    extended = blob + platform_wrap + boot_id + u64(not_after + 30 * 86_400_000)
    local_open("local blob trailer not_after extended", extended, boot_id, not_after + 1, error="decrypt_failed",
               comment="trailer edited to pass the expiry check; the AD still binds the real not_after")
    new_boot = synth("next boot", 16)
    reboot = blob + platform_wrap + new_boot + u64(not_after)
    local_open("local blob trailer boot_id replaced", reboot, new_boot, not_after - 1, error="decrypt_failed",
               comment="trailer edited to the current boot_id; the AD still binds the original")
    local_open("local blob without platform wrap", blob + boot_id + u64(not_after), boot_id, 0, error="malformed")

    # --- no-TPM device-key blob (§8.1) ---
    dk_nonce = synth("device key nonce", 24)
    dk_ad = tag("pvault/v1/device-key") + ACCOUNT + DEVICE
    dk_blob = xchacha_seal(kek, dk_nonce, ED_SEED, dk_ad)
    out.append(
        vec(
            "device key blob seal",
            {"kind": "device-key-blob", "kek": h(kek), "account_id": h(ACCOUNT), "device_id": h(DEVICE),
             "seed": h(ED_SEED)},
            rng=[dk_nonce],
            expected={"ad": h(dk_ad), "blob": h(dk_blob), "public_key": h(ED_PUB)},
            comment="rng: nonce (24)",
        )
    )

    def dk_open(name, kk, blob_, dev, error):
        out.append(vec(name, {"kind": "device-key-blob-open", "kek": h(kk), "blob": h(blob_),
                              "account_id": h(ACCOUNT), "device_id": h(dev)}, error=error))

    dk_open("device key blob other device", kek, dk_blob, OTHER_DEVICE, "decrypt_failed")
    dk_open("device key blob after mp change", synth("kek after mp change"), dk_blob, DEVICE, "decrypt_failed")
    tampered = bytearray(dk_blob)
    tampered[30] ^= 1
    dk_open("device key blob tampered", kek, bytes(tampered), DEVICE, "decrypt_failed")
    dk_open("device key blob truncated", kek, dk_blob[:-1], DEVICE, "malformed")

    # --- boot marker (api.md §4.6) ---
    out.append(
        vec(
            "boot marker",
            {"kind": "boot-marker", "boot_id": h(boot_id), "device_id": h(DEVICE)},
            expected={"boot_marker": h(sha256(boot_id + DEVICE)[:16])},
        )
    )
    return out


# ==================================================================================================
# web-bundle.json
# ==================================================================================================

RELEASE_SEED = synth("release sign key (test only)")
RELEASE_PUB = ed_pub(RELEASE_SEED)
OTHER_RELEASE_SEED = synth("someone else's key")

CSP = (
    b"default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; "
    b"font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; "
    b"require-trusted-types-for 'script'"
)
HEADERS = [
    ("content-security-policy", CSP),
    ("cross-origin-embedder-policy", b"require-corp"),
    ("cross-origin-opener-policy", b"same-origin"),
    ("referrer-policy", b"no-referrer"),
    ("x-content-type-options", b"nosniff"),
]
FILES = [
    ("/", "text/html; charset=utf-8", b"<!doctype html><title>synthetic viewer</title><script src=/assets/app-3f2a.js></script>"),
    ("/assets/app-3f2a.js", "text/javascript", b"/* synthetic */ import init from './pvault_wasm-9c1e.js'; init();"),
    ("/assets/pvault_wasm-9c1e.wasm", "application/wasm", b"\x00asm\x01\x00\x00\x00"),
    ("/ceremony", "text/html; charset=utf-8", b"<!doctype html><title>synthetic ceremony</title>"),
]


def bundle_body(counter, created, version, headers, files, fmt=1, sort=True, trailing=b""):
    if sort:
        headers = sorted(headers, key=lambda x: x[0].encode())
        files = sorted(files, key=lambda x: x[0].encode())
    b = tag("pvault/v1/web-bundle") + bytes([fmt]) + u64(counter) + u64(created) + var(version.encode())
    b += u32(len(headers))
    for name, value in headers:
        b += var(name.encode()) + var(value)
    b += u32(len(files))
    for path, ctype, content in files:
        b += var(path.encode()) + var(ctype.encode()) + sha256(content)
    return b + trailing


def web_bundle_vectors():
    out = []
    counter, created, version = 42, 1_790_000_000_000, "1.0.0-synthetic"
    body = bundle_body(counter, created, version, HEADERS, FILES)
    sig = ed_sign(RELEASE_SEED, body)
    manifest = body + sig
    out.append(
        vec(
            "manifest sign and verify",
            {
                "kind": "web-bundle",
                "release_seed": h(RELEASE_SEED),
                "release_counter": counter,
                "created_at_ms": created,
                "version": version,
                "headers": [{"name": n, "value": h(v)} for n, v in sorted(HEADERS)],
                "files": [{"path": p, "content_type": c, "content": h(x), "sha256": h(sha256(x))}
                          for p, c, x in sorted(FILES, key=lambda f: f[0].encode())],
            },
            expected={"body": h(body), "signature": h(sig), "manifest": h(manifest), "release_public_key": h(RELEASE_PUB)},
            comment="Ed25519 signature from OpenSSL; the core signs only in this test helper",
        )
    )

    served = [{"name": n.upper() if i % 2 else n, "value": h(v)} for i, (n, v) in enumerate(HEADERS)]

    def verify_case(name, man, error=None, expected=None, highest=None, fetch=None, headers=None, pub=RELEASE_PUB, comment=None):
        inputs = {"kind": "web-bundle-verify", "manifest": h(man), "release_public_key": h(pub)}
        if highest is not None:
            inputs["highest_seen"] = highest
        if fetch is not None:
            p, c, x = fetch
            inputs["fetch"] = {"path": p, "content_type": c, "content": h(x)}
        if headers is not None:
            inputs["served_headers"] = headers
        out.append(vec(name, inputs, expected=expected, error=error, comment=comment))

    verify_case("same release_counter accepted", manifest, expected={"release_counter": counter}, highest=counter,
                fetch=FILES[1], headers=served, comment="fetching the same release again; header names in any case")
    verify_case("lower release_counter", manifest, error="release_counter_rollback", highest=counter + 1,
                comment="the client has seen release 43: an older signed manifest is a rollback")
    verify_case("file hash mismatch", manifest, error="file_hash_mismatch", highest=counter,
                fetch=(FILES[1][0], FILES[1][1], FILES[1][2] + b"/* injected */"))
    verify_case("content type mismatch", manifest, error="content_type_mismatch",
                fetch=(FILES[1][0], "text/plain", FILES[1][2]))
    verify_case("unknown file", manifest, error="unknown_file",
                fetch=("/assets/extra.js", "text/javascript", b"/* not released */"))
    csp_changed = [dict(x) for x in served]
    csp_changed[0]["value"] = h(CSP.replace(b"script-src 'self'", b"script-src 'self' https://cdn.invalid"))
    verify_case("csp mismatch", manifest, error="csp_mismatch", headers=csp_changed,
                comment="served CSP differs from the signed one")
    verify_case("csp missing", manifest, error="csp_mismatch", headers=served[1:])
    other_changed = [dict(x) for x in served]
    other_changed[2]["value"] = h(b"unsafe-none")
    verify_case("coop mismatch", manifest, error="header_mismatch", headers=other_changed)

    verify_case("signed by another key", body + ed_sign(OTHER_RELEASE_SEED, body), error="signature_invalid")
    tampered = bundle_body(counter + 1, created, version, HEADERS, FILES)
    verify_case("counter edited after signing", tampered + sig, error="signature_invalid")
    verify_case("truncated", manifest[:40], error="malformed", comment="shorter than a signature")
    verify_case("last byte cut", manifest[:-1], error="signature_invalid",
                comment="body and signature boundaries shift, so the signature no longer verifies")

    def signed(b):
        return b + ed_sign(RELEASE_SEED, b)

    unsorted_files = [FILES[3], FILES[0], FILES[1], FILES[2]]
    verify_case("unsorted files", signed(bundle_body(counter, created, version, HEADERS, unsorted_files, sort=False)),
                error="malformed", comment="validly signed, but files not sorted by path")
    dup = HEADERS + [("referrer-policy", b"no-referrer")]
    verify_case("duplicate header", signed(bundle_body(counter, created, version, dup, FILES)), error="malformed")
    verify_case("missing referrer-policy", signed(bundle_body(counter, created, version, [x for x in HEADERS if x[0] != "referrer-policy"], FILES)),
                error="missing_header")
    verify_case("missing ceremony page", signed(bundle_body(counter, created, version, HEADERS, [f for f in FILES if f[0] != "/ceremony"])),
                error="missing_file")
    upper = [("Content-Security-Policy", CSP)] + HEADERS[1:]
    verify_case("upper-case header name", signed(bundle_body(counter, created, version, upper, FILES)), error="malformed")
    rel = [("assets/app-3f2a.js", "text/javascript", b"x")] + FILES
    verify_case("relative path", signed(bundle_body(counter, created, version, HEADERS, rel)), error="malformed")
    verify_case("format byte 2", signed(bundle_body(counter, created, version, HEADERS, FILES, fmt=2)), error="malformed")
    verify_case("trailing bytes", signed(bundle_body(counter, created, version, HEADERS, FILES, trailing=b"\x00")), error="malformed")
    return out


def main():
    write("ed25519", "crypto.md §13", f"RFC 8032 §7.1 (gen/device_rfc8032_7_1.json); negative cases built by {GEN}", ed25519_vectors())
    write("device", "crypto.md §8", f"{GEN} (pyca/cryptography Ed25519 + ECDSA P-256 RFC 6979, PyNaCl XChaCha20-Poly1305)", device_vectors())
    write("web-bundle", "crypto.md §16", f"{GEN} (pyca/cryptography Ed25519)", web_bundle_vectors())


if __name__ == "__main__":
    main()
