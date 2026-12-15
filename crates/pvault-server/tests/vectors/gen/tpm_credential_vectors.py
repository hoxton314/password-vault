#!/usr/bin/env python3
"""Generator for tests/vectors/tpm_credential.json: server-side TPM credential activation
(MakeCredential, TPM 2.0 Library Part 1 §24; crypto.md §26.11, D84 GAP-ATT-3c).

Independent of the Rust code under test. The structures are re-implemented here from the TPM 2.0
specification text (Part 1 §11.4.10.2 KDFa, §11.4.10.3 KDFe, §24.4–24.5; Part 2 TPMT_PUBLIC), and
every primitive comes from pyca/cryptography:
  - KDFa = KBKDFHMAC (NIST SP 800-108 counter mode, counter before fixed data, r = 32, L = 32 bits,
    label ‖ 0x00 ‖ context),
  - KDFe = ConcatKDFHash (NIST SP 800-56A §5.8.1, OtherInfo = label ‖ 0x00 ‖ PartyU ‖ PartyV),
  - ECDH P-256 (ec.ECDH), AES-CFB (CFB, the full-block "CFB128" mode the TPM uses), HMAC-SHA256.

Each ECC vector is also checked here by an ActivateCredential emulation with the EK private key
(recompute the seed from the ephemeral point, verify the HMAC, decrypt the identity), so a vector
that a TPM couldn't activate is never written.

The RSA OAEP step is randomised in pyca/cryptography, so the RSA vectors give the seed and check
`wrap` only; the full RSA path (OAEP with label "IDENTITY\\0" included) is checked against the
deterministic vector of google/go-tpm (legacy/tpm2/credactivation, in tests/tpm_credential.rs).

All keys are synthetic test keys. Run from anywhere:

    python3 -m venv venv && venv/bin/pip install cryptography
    venv/bin/python -I crates/pvault-server/tests/vectors/gen/tpm_credential_vectors.py

It rewrites ../tpm_credential.json. Output is deterministic.
"""

import hashlib
import hmac
import json
import pathlib
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
from cryptography.hazmat.primitives.kdf.kbkdf import CounterLocation, KBKDFHMAC, Mode

OUT = pathlib.Path(__file__).resolve().parent.parent / "tpm_credential.json"

ALG_SHA256 = 0x000B
ALG_NULL = 0x0010
ALG_AES = 0x0006
ALG_CFB = 0x0043
ALG_ECC = 0x0023
ECC_P256 = 0x0003
# EK template attributes (TCG EK Credential Profile, template L-2): fixedTPM, fixedParent,
# sensitiveDataOrigin, adminWithPolicy, restricted, decrypt.
EK_ATTRS = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 7) | (1 << 16) | (1 << 17)
# The EK template's authPolicy (PolicySecret(TPM_RH_ENDORSEMENT)), as in the TCG profile.
EK_POLICY = bytes.fromhex("837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa")


def u16(n):
    return struct.pack(">H", n)


def u32(n):
    return struct.pack(">I", n)


def tpm2b(b):
    return u16(len(b)) + b


def kdfa(key, label, ctx_u, ctx_v, bits):
    k = KBKDFHMAC(
        algorithm=hashes.SHA256(),
        mode=Mode.CounterMode,
        length=bits // 8,
        rlen=4,
        llen=4,
        location=CounterLocation.BeforeFixed,
        label=label.encode(),
        context=ctx_u + ctx_v,
        fixed=None,
    )
    return k.derive(key)


def kdfe(z, label, party_u, party_v):
    k = ConcatKDFHash(algorithm=hashes.SHA256(), length=32, otherinfo=label.encode() + b"\0" + party_u + party_v)
    return k.derive(z)


def ecc_ek_public(x, y, aes_bits=128):
    # TPMT_PUBLIC: type, nameAlg, objectAttributes, authPolicy, TPMS_ECC_PARMS, unique.
    parms = u16(ALG_AES) + u16(aes_bits) + u16(ALG_CFB) + u16(ALG_NULL) + u16(ECC_P256) + u16(ALG_NULL)
    return u16(ALG_ECC) + u16(ALG_SHA256) + u32(EK_ATTRS) + tpm2b(EK_POLICY) + parms + tpm2b(x) + tpm2b(y)


def name_of(public_area):
    return u16(ALG_SHA256) + hashlib.sha256(public_area).digest()


def cfb(key, data, decrypt=False):
    c = Cipher(algorithms.AES(key), modes.CFB(b"\0" * 16))
    op = c.decryptor() if decrypt else c.encryptor()
    return op.update(data) + op.finalize()


def wrap(seed, sym_bits, ak_name, secret):
    sym_key = kdfa(seed, "STORAGE", ak_name, b"", sym_bits)
    enc_identity = cfb(sym_key, tpm2b(secret))
    hmac_key = kdfa(seed, "INTEGRITY", b"", b"", 256)
    outer = hmac.new(hmac_key, enc_identity + ak_name, hashlib.sha256).digest()
    return tpm2b(tpm2b(outer) + enc_identity)


def activate(ek_priv, ek_x, credential_blob, encrypted_secret, ak_name, sym_bits):
    """ActivateCredential emulation (Part 3 §12.5) with the EK private key."""
    inner = encrypted_secret[2:]
    xl = struct.unpack(">H", inner[:2])[0]
    ex = inner[2 : 2 + xl]
    ey = inner[4 + xl :]
    eph = ec.EllipticCurvePublicNumbers(int.from_bytes(ex, "big"), int.from_bytes(ey[: 32], "big"), ec.SECP256R1()).public_key()
    z = ek_priv.exchange(ec.ECDH(), eph)
    seed = kdfe(z, "IDENTITY", ex, ek_x)
    idobj = credential_blob[2:]
    hl = struct.unpack(">H", idobj[:2])[0]
    outer = idobj[2 : 2 + hl]
    enc_identity = idobj[2 + hl :]
    hmac_key = kdfa(seed, "INTEGRITY", b"", b"", 256)
    assert hmac.compare_digest(outer, hmac.new(hmac_key, enc_identity + ak_name, hashlib.sha256).digest())
    plain = cfb(kdfa(seed, "STORAGE", ak_name, b"", sym_bits), enc_identity, decrypt=True)
    assert struct.unpack(">H", plain[:2])[0] == len(plain) - 2
    return plain[2:]


def ecc_vector(name, ek_d, eph_d, ak_public, secret, aes_bits=128):
    ek_priv = ec.derive_private_key(ek_d, ec.SECP256R1())
    n = ek_priv.public_key().public_numbers()
    ek_x, ek_y = n.x.to_bytes(32, "big"), n.y.to_bytes(32, "big")
    eph_priv = ec.derive_private_key(eph_d, ec.SECP256R1())
    en = eph_priv.public_key().public_numbers()
    ex, ey = en.x.to_bytes(32, "big"), en.y.to_bytes(32, "big")
    z = eph_priv.exchange(ec.ECDH(), ek_priv.public_key())
    seed = kdfe(z, "IDENTITY", ex, ek_x)
    ak_name = name_of(ak_public)
    blob = wrap(seed, aes_bits, ak_name, secret)
    enc_secret = tpm2b(tpm2b(ex) + tpm2b(ey))
    assert activate(ek_priv, ek_x, blob, enc_secret, ak_name, aes_bits) == secret
    return {
        "kind": "ecc",
        "name": name,
        "ek_public_area": ecc_ek_public(ek_x, ek_y, aes_bits).hex(),
        "ephemeral_scalar": eph_d.to_bytes(32, "big").hex(),
        "ak_public_area": ak_public.hex(),
        "ak_name": ak_name.hex(),
        "secret": secret.hex(),
        "seed": seed.hex(),
        "credential_blob": blob.hex(),
        "encrypted_secret": enc_secret.hex(),
    }


def ak_public(x_seed):
    # A restricted ECDSA P-256 signing AK (attributes fixedTPM, fixedParent, sensitiveDataOrigin,
    # userWithAuth, restricted, sign); the point is synthetic but on the curve.
    d = int.from_bytes(hashlib.sha256(x_seed).digest(), "big") % (2**255) + 1
    n = ec.derive_private_key(d, ec.SECP256R1()).public_key().public_numbers()
    attrs = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 16) | (1 << 18)
    parms = u16(ALG_NULL) + u16(0x0018) + u16(ALG_SHA256) + u16(ECC_P256) + u16(ALG_NULL)
    return u16(ALG_ECC) + u16(ALG_SHA256) + u32(attrs) + tpm2b(b"") + parms + tpm2b(n.x.to_bytes(32, "big")) + tpm2b(n.y.to_bytes(32, "big"))


def main():
    vectors = []
    # KDFa (SP 800-108 counter mode) alone.
    for i, (key, label, cu, cv, bits) in enumerate(
        [
            (bytes(range(32)), "STORAGE", bytes.fromhex("000b") + bytes(32), b"", 128),
            (bytes(range(16)), "INTEGRITY", b"", b"", 256),
            (b"\xaa" * 48, "STORAGE", b"\x01\x02", b"\x03", 256),
        ]
    ):
        vectors.append({"kind": "kdfa", "name": f"kdfa-{i}", "key": key.hex(), "label": label, "context_u": cu.hex(), "context_v": cv.hex(), "bits": bits, "out": kdfa(key, label, cu, cv, bits).hex()})
    # KDFe (SP 800-56A ConcatKDF) alone.
    vectors.append({"kind": "kdfe", "name": "kdfe-0", "z": (b"\x11" * 32).hex(), "label": "IDENTITY", "party_u": (b"\x22" * 32).hex(), "party_v": (b"\x33" * 32).hex(), "out": kdfe(b"\x11" * 32, "IDENTITY", b"\x22" * 32, b"\x33" * 32).hex()})
    # wrap alone (the RSA path after OAEP), spec seed length 32 (Part 1 B.10.4).
    ak1 = ak_public(b"ak-1")
    vectors.append({"kind": "wrap", "name": "wrap-rsa-seed32", "seed": hashlib.sha256(b"seed-1").digest().hex(), "sym_bits": 128, "ak_name": name_of(ak1).hex(), "secret": hashlib.sha256(b"secret-1").digest().hex(), "credential_blob": wrap(hashlib.sha256(b"seed-1").digest(), 128, name_of(ak1), hashlib.sha256(b"secret-1").digest()).hex()})
    # Full ECC MakeCredential.
    vectors.append(ecc_vector("ecc-1", 0x1F2E3D4C5B6A79880123456789ABCDEF0123456789ABCDEF0123456789ABCDEF, 0x0A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20212223242526272829, ak1, hashlib.sha256(b"secret-1").digest()))
    vectors.append(ecc_vector("ecc-2-aes256", 0x7777777777777777777777777777777777777777777777777777777777777777, 0x5555555555555555555555555555555555555555555555555555555555555555, ak_public(b"ak-2"), hashlib.sha256(b"secret-2").digest(), aes_bits=256))
    OUT.write_text(json.dumps({"source": "tests/vectors/gen/tpm_credential_vectors.py (pyca/cryptography)", "vectors": vectors}, indent=1) + "\n")


if __name__ == "__main__":
    main()
