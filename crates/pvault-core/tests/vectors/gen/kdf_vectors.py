#!/usr/bin/env python3
"""Generates argon2id.json, kdf-split.json and recovery-key.json (crypto.md §13).

Independent of the Rust code under test: Argon2id from argon2-cffi (the reference C implementation),
HKDF from `cryptography`, XChaCha20-Poly1305 from PyNaCl (libsodium), Ed25519 from `cryptography`,
SHA-256 from hashlib, NFC from Python's `unicodedata`, and Crockford Base32, the checksum and the typo
hint search written out below from crypto.md §7.2. The RFC 9106 §5.3 value is copied from the RFC.

All inputs are synthetic: keys, salts and nonces are SHA-256 of a fixed label; passwords are made-up
phrases. Run from this directory:

    python3 -m venv venv && venv/bin/pip install argon2-cffi cryptography pynacl
    venv/bin/python kdf_vectors.py          # rewrites ../argon2id.json ../kdf-split.json ../recovery-key.json

Tested with argon2-cffi 25.1.0, cryptography 50.0.2, PyNaCl 1.6.2, Python 3.13.
"""

import base64
import hashlib
import json
import os
import struct
import unicodedata

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")

# --- constants from crypto.md -------------------------------------------------------------------

FLOOR_M, FLOOR_T = 65_536, 3          # §2.3
CEIL_M, CEIL_T = 262_144, 10          # §2.3
SERVER_M, SERVER_T, SERVER_P = 19_456, 2, 1  # §2.4, OPEN-3
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"  # §7.2 Crockford


def tag(name):
    return name.encode() + b"\x00"


def synth(label, n):
    """n synthetic bytes: SHA-256 chain over a label."""
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"pvault-test-vector/{label}/{i}".encode()).digest()
        i += 1
    return out[:n]


def hx(b):
    return b.hex()


# --- §2.2 KdfParams, MK ---------------------------------------------------------------------------


def kdf_params(m, t, salt, alg=1, p=1):
    return struct.pack(">BIII", alg, m, t, p) + salt


def mk(mp, m, t, salt):
    pwd = unicodedata.normalize("NFC", mp).encode("utf-8")
    return hash_secret_raw(pwd, salt, time_cost=t, memory_cost=m, parallelism=1,
                           hash_len=32, type=Type.ID, version=19)


# --- §2.4 split, AuthHash --------------------------------------------------------------------------


def expand(prk, info):
    return HKDFExpand(algorithm=hashes.SHA256(), length=32, info=info).derive(prk)


def split(mk_, account_id):
    return (expand(mk_, tag("pvault/v1/auth-key") + account_id),
            expand(mk_, tag("pvault/v1/kek") + account_id))


def b64_phc(b):
    return base64.b64encode(b).decode().rstrip("=")


def server_hash(key, salt, m=SERVER_M, t=SERVER_T, p=SERVER_P, alg="argon2id", v=19):
    typ = {"argon2id": Type.ID, "argon2i": Type.I}[alg]
    out = hash_secret_raw(key, salt, time_cost=t, memory_cost=m, parallelism=p, hash_len=32,
                          type=typ, version=v)
    return f"${alg}$v={v}$m={m},t={t},p={p}${b64_phc(salt)}${b64_phc(out)}"


# --- §7 recovery ----------------------------------------------------------------------------------


def rk_derive(rk, account_id, gen):
    def one(name):
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=account_id,
                    info=tag(name) + struct.pack(">I", gen)).derive(rk)
    return one("pvault/v1/recovery-wrap"), one("pvault/v1/recovery-auth")


def b32_data(key):
    n = int.from_bytes(key, "big") << 4  # 256 bits + 4 zero pad bits = 52 × 5
    return "".join(ALPHABET[(n >> (5 * (51 - i))) & 31] for i in range(52))


def b32_decode_data(syms):
    n = 0
    for s in syms:
        n = (n << 5) | ALPHABET.index(s)
    assert n & 0xF == 0
    return (n >> 4).to_bytes(32, "big")


def checksum(key):
    h = hashlib.sha256(tag("pvault/v1/recovery-checksum") + key).digest()
    v = int.from_bytes(h[:3], "big") >> 4
    return "".join(ALPHABET[(v >> s) & 31] for s in (15, 10, 5, 0))


def printed(key):
    syms = b32_data(key) + checksum(key)
    return "PV1-" + "-".join(syms[i:i + 4] for i in range(0, 56, 4))


def body(s):
    """The 56 symbols of a canonical printed string."""
    return s[4:].replace("-", "")


def fmt(syms56, prefix=True):
    groups = "-".join(syms56[i:i + 4] for i in range(0, 56, 4))
    return ("PV1-" if prefix else "") + groups


def pad_ok(sym):
    return ALPHABET.index(sym) & 0xF == 0


def hint(syms):
    """Groups (1-based) where one substitution or one neighbour swap fixes the checksum."""
    syms = list(syms)
    typed = "".join(syms[52:])

    def ok(work):
        return checksum(b32_decode_data(work[:52])) == typed

    groups = set()
    for i in range(52):
        orig = syms[i]
        for s in ALPHABET:
            if s == orig or (i == 51 and not pad_ok(s)):
                continue
            w = syms[:]
            w[i] = s
            if ok(w):
                groups.add(i // 4 + 1)
    for i in range(51):
        if syms[i] == syms[i + 1] or (i + 1 == 51 and not pad_ok(syms[i])):
            continue
        w = syms[:]
        w[i], w[i + 1] = w[i + 1], w[i]
        if ok(w):
            groups.update({i // 4 + 1, (i + 1) // 4 + 1})
    right = checksum(b32_decode_data(syms[:52]))
    diffs = [j for j in range(4) if right[j] != typed[j]]
    swapped = (len(diffs) == 2 and diffs[1] == diffs[0] + 1
               and right[diffs[0]] == typed[diffs[1]] and right[diffs[1]] == typed[diffs[0]])
    if len(diffs) == 1 or swapped:
        groups.add(14)
    return groups.pop() if len(groups) == 1 else None


def bundle_recovery(wrap_key, account_id, epoch, gen, plaintext, nonce):
    ad = tag("pvault/v1/bundle/recovery") + account_id + struct.pack(">II", epoch, gen)
    ct = crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, ad, nonce, wrap_key)
    return nonce + ct


def ed25519_pk(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


# --- files ----------------------------------------------------------------------------------------


def vec(name, inputs, expected=None, error=None, rng=None, comment=None):
    v = {"name": name}
    if comment:
        v["comment"] = comment
    v["inputs"] = inputs
    if rng:
        v["rng"] = [hx(r) for r in rng]
    v["expected"] = expected
    v["error"] = error
    return v


def write(name, spec, source, vectors):
    doc = {"construction": name, "spec": spec, "version": 1, "source": source, "vectors": vectors}
    with open(os.path.join(OUT, f"{name}.json"), "w", encoding="ascii") as f:
        json.dump(doc, f, indent=2, ensure_ascii=True)
        f.write("\n")


def gen_argon2id():
    v = []
    v.append(vec(
        "rfc9106-5.3-argon2id",
        {"op": "rfc9106", "password": hx(b"\x01" * 32), "salt": hx(b"\x02" * 16),
         "secret": hx(b"\x03" * 8), "ad": hx(b"\x04" * 12), "m_kib": 32, "t": 3, "p": 4},
        {"tag": "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"},
        comment="RFC 9106 §5.3 test vector, through the argon2 crate directly (K and X are not "
                "used by pvault, p = 4 is not allowed by KdfParams)"))

    for name, m, t, label in [("encode-default", 65_536, 3, "salt-a"),
                              ("encode-ceiling", CEIL_M, CEIL_T, "salt-b"),
                              ("encode-odd", 0x01020304, 0x0a0b0c0d, "salt-c")]:
        salt = synth(label, 16)
        v.append(vec(name, {"op": "encode", "m_kib": m, "t": t, "salt": hx(salt)},
                     {"kdf_params": hx(kdf_params(m, t, salt))}))

    # MK with tiny parameters (KATs only; below the floor, so only through the test-vectors path).
    tiny_m, tiny_t = 64, 2
    salt = synth("mk-salt", 16)
    cases = [
        ("mk-ascii", "correct horse battery staple synthetic", None),
        ("mk-nfc-composed", "café crème synthetic", "composed and decomposed é give the same MK"),
        ("mk-nfc-decomposed", "café crème synthetic", "decomposed input, same MK as mk-nfc-composed"),
        ("mk-nfc-angstrom-sign", "Å synthetic", "U+212B ANGSTROM SIGN → U+00C5 under NFC"),
        ("mk-nfc-a-ring", "Å synthetic", "same MK as mk-nfc-angstrom-sign"),
        ("mk-nfc-hangul-jamo", "한 synthetic", "conjoining jamo compose to U+D55C"),
        ("mk-not-nfkc-ligature", "ﬁle synthetic", "NFC keeps U+FB01; MK differs from mk-not-nfkc-plain"),
        ("mk-not-nfkc-plain", "file synthetic", None),
        ("mk-polish", "zażółć gęślą jaźń", None),
        ("mk-no-trim", "  synthetic  ", "no trimming"),
        ("mk-empty", "", "empty MP is a valid Argon2 input; the strength check refuses it elsewhere"),
    ]
    for name, mp, comment in cases:
        v.append(vec(name, {"op": "mk", "mp": mp, "kdf_params": hx(kdf_params(tiny_m, tiny_t, salt))},
                     {"mk": hx(mk(mp, tiny_m, tiny_t, salt)),
                      "nfc_utf8": hx(unicodedata.normalize("NFC", mp).encode())},
                     comment=comment))
    assert v[-10]["expected"]["mk"] == v[-9]["expected"]["mk"]
    assert v[-8]["expected"]["mk"] == v[-7]["expected"]["mk"]
    assert v[-5]["expected"]["mk"] != v[-4]["expected"]["mk"]

    # Pre-login checks (§2.3). Positive ones derive MK through the production path at the floor.
    acct = synth("account-a", 16)
    other = synth("account-b", 16)
    s1, s2 = synth("prelogin-salt-1", 16), synth("prelogin-salt-2", 16)
    mp = "seven words of synthetic diceware for the vectors"
    floor = kdf_params(FLOOR_M, FLOOR_T, s1)
    rem = {"remembered_account_id": hx(acct), "remembered_kdf_params": hx(floor)}

    def pre(name, params, remembered, expected=None, error=None, account=acct, comment=None,
            with_mk=False):
        inputs = {"op": "prelogin", "account_id": hx(account), "kdf_params": hx(params), "mp": mp}
        if remembered:
            inputs.update(remembered)
        if expected is not None and with_mk:
            m, t = struct.unpack(">II", params[1:9])
            expected = dict(expected, mk=hx(mk(mp, m, t, params[13:])))
        return vec(name, inputs, expected, error, comment=comment)

    v += [
        pre("prelogin-first-use-floor", floor, None, {"notice": "first_use"}, with_mk=True,
            comment="fresh device: only the floor protects it; MK at 64 MiB / t=3"),
        pre("prelogin-unchanged", floor, rem, {"notice": "unchanged"}),
        pre("prelogin-salt-changed", kdf_params(FLOOR_M, FLOOR_T, s2), rem, {"notice": "changed"},
            with_mk=True, comment="MP changed on another device: allowed with the notice"),
        pre("prelogin-raised", kdf_params(131_072, 4, s1), rem, {"notice": "changed"}),
        pre("prelogin-ceiling", kdf_params(CEIL_M, CEIL_T, s1), None, {"notice": "first_use"}),
        # Negative: every one must fail before hashing.
        pre("prelogin-below-floor-m", kdf_params(FLOOR_M - 1, FLOOR_T, s1), None, error="kdf_below_floor"),
        pre("prelogin-below-floor-t", kdf_params(FLOOR_M, FLOOR_T - 1, s1), None, error="kdf_below_floor"),
        pre("prelogin-below-floor-tiny", kdf_params(64, 1, s1), rem, error="kdf_below_floor",
            comment="what a malicious server would serve for a cheap AuthKey"),
        pre("prelogin-above-ceiling-m", kdf_params(CEIL_M + 1, FLOOR_T, s1), None, error="kdf_above_ceiling"),
        pre("prelogin-above-ceiling-t", kdf_params(FLOOR_M, CEIL_T + 1, s1), None, error="kdf_above_ceiling"),
        pre("prelogin-above-ceiling-huge", kdf_params(0xFFFFFFFF, 0xFFFFFFFF, s1), None,
            error="kdf_above_ceiling", comment="4 TiB: would abort if hashed, so it proves the check runs first"),
        pre("prelogin-p2", kdf_params(FLOOR_M, FLOOR_T, s1, p=2), None, error="kdf_unsupported"),
        pre("prelogin-p0", kdf_params(FLOOR_M, FLOOR_T, s1, p=0), None, error="kdf_unsupported"),
        pre("prelogin-alg2", kdf_params(FLOOR_M, FLOOR_T, s1, alg=2), None, error="kdf_unsupported"),
        pre("prelogin-alg0", kdf_params(FLOOR_M, FLOOR_T, s1, alg=0), None, error="kdf_unsupported"),
        pre("prelogin-short", floor[:28], None, error="kdf_unsupported"),
        pre("prelogin-long", floor + b"\x00", None, error="kdf_unsupported"),
        pre("prelogin-account-id-changed", floor, rem, error="account_id_changed", account=other),
        pre("prelogin-downgrade-m", kdf_params(FLOOR_M, FLOOR_T, s2),
            {"remembered_account_id": hx(acct), "remembered_kdf_params": hx(kdf_params(131_072, 3, s1))},
            error="kdf_downgraded"),
        pre("prelogin-downgrade-t", kdf_params(131_072, 3, s1),
            {"remembered_account_id": hx(acct), "remembered_kdf_params": hx(kdf_params(65_536, 4, s1))},
            error="kdf_downgraded", comment="more memory doesn't excuse fewer iterations"),
    ]
    write("argon2id", "crypto.md §2.2, §2.3",
          "RFC 9106 §5.3; others: gen/kdf_vectors.py (argon2-cffi, unicodedata)", v)


def gen_kdf_split():
    v = []
    for label in ["a", "b"]:
        mk_ = synth(f"split-mk-{label}", 32)
        acct = synth(f"split-account-{label}", 16)
        auth, kek = split(mk_, acct)
        v.append(vec(f"split-{label}", {"op": "split", "mk": hx(mk_), "account_id": hx(acct)},
                     {"auth_key": hx(auth), "kek": hx(kek)}))
    # Same MK, other account id: both outputs change.
    mk_ = synth("split-mk-a", 32)
    acct = synth("split-account-c", 16)
    auth, kek = split(mk_, acct)
    v.append(vec("split-other-account", {"op": "split", "mk": hx(mk_), "account_id": hx(acct)},
                 {"auth_key": hx(auth), "kek": hx(kek)}))

    # End to end: MP → (check at the floor) → MK → AuthKey, KEK.
    mp = "another synthetic seven word master pass phrase"
    acct = synth("e2e-account", 16)
    salt = synth("e2e-salt", 16)
    mk_ = mk(mp, FLOOR_M, FLOOR_T, salt)
    auth, kek = split(mk_, acct)
    v.append(vec("derive-floor-e2e", {"op": "derive", "mp": mp, "account_id": hx(acct),
                                      "kdf_params": hx(kdf_params(FLOOR_M, FLOOR_T, salt))},
                 {"mk": hx(mk_), "auth_key": hx(auth), "kek": hx(kek)}))

    # AuthHash (server, OPEN-3 parameters; salt is the one rng draw).
    for label in ["a", "b"]:
        key = synth(f"authhash-key-{label}", 32)
        salt = synth(f"authhash-salt-{label}", 16)
        v.append(vec(f"auth-hash-{label}", {"op": "auth_hash", "auth_key": hx(key)},
                     {"phc": server_hash(key, salt)}, rng=[salt]))
    key = synth("authhash-key-a", 32)
    salt = synth("authhash-salt-a", 16)
    good = server_hash(key, salt)
    wrong = synth("authhash-key-wrong", 32)

    def verify(name, k, phc, error, comment=None):
        return vec(name, {"op": "verify", "auth_key": hx(k), "phc": phc}, None, error, comment=comment)

    v += [
        verify("verify-wrong-key", wrong, good, "auth_hash_mismatch"),
        verify("verify-argon2i", key, server_hash(key, salt, alg="argon2i"), "auth_hash_malformed"),
        verify("verify-other-m", key, server_hash(key, salt, m=4096), "auth_hash_malformed"),
        verify("verify-other-t", key, server_hash(key, salt, t=1), "auth_hash_malformed"),
        verify("verify-v16", key, server_hash(key, salt, v=16), "auth_hash_malformed"),
        verify("verify-short-salt", key, server_hash(key, salt[:8]), "auth_hash_malformed"),
        verify("verify-no-hash", key, good.rsplit("$", 1)[0], "auth_hash_malformed"),
        verify("verify-garbage", key, "not a phc string", "auth_hash_malformed"),
    ]
    write("kdf-split", "crypto.md §2.4", "gen/kdf_vectors.py (cryptography HKDF, argon2-cffi)", v)


def gen_recovery():
    v = []
    acct = synth("recovery-account", 16)

    def gen_vec(name, rk, gen, salt, comment=None):
        wrap, auth = rk_derive(rk, acct, gen)
        s = printed(rk)
        assert all(c in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:" for c in s)  # QR alnum
        return vec(name, {"op": "generate", "account_id": hx(acct), "recovery_gen": gen},
                   {"recovery_key": hx(rk), "printed": s, "qr_payload": s, "recovery_wrap_key": hx(wrap),
                    "recovery_auth_key": hx(auth), "recovery_auth_hash": server_hash(auth, salt)},
                   rng=[rk, salt], comment=comment)

    # A key whose encoding has both 0 and 1, for the I/L/O cases.
    i = 0
    while True:
        rk = synth(f"recovery-key-{i}", 32)
        d = b32_data(rk)
        if "0" in d and "1" in d:
            break
        i += 1
    rk_b = synth("recovery-key-gen2", 32)
    v += [
        gen_vec("generate-gen1", rk, 1, synth("rah-salt-1", 16)),
        gen_vec("generate-gen2", rk, 2, synth("rah-salt-2", 16),
                comment="same key, recovery_gen 2: both derived keys change"),
        gen_vec("generate-new-key-gen2", rk_b, 2, synth("rah-salt-3", 16)),
        gen_vec("generate-all-zero", b"\x00" * 32, 1, synth("rah-salt-4", 16)),
        gen_vec("generate-all-ff", b"\xff" * 32, 1, synth("rah-salt-5", 16),
                comment="last data symbol carries one key bit: G (16)"),
    ]

    s = printed(rk)
    b = body(s)

    def parse_ok(name, kit, comment=None):
        return vec(name, {"op": "parse", "kit": kit}, {"recovery_key": hx(rk)}, comment=comment)

    ilo = "".join({"1": "IlLi"[k % 4], "0": "Oo"[k % 2]}.get(c, c) for k, c in enumerate(s))
    v += [
        parse_ok("parse-canonical", s),
        parse_ok("parse-lowercase", s.lower()),
        parse_ok("parse-spaces", s.replace("-", " ")),
        parse_ok("parse-no-separators", b),
        parse_ok("parse-no-prefix-grouped", fmt(b, prefix=False)),
        parse_ok("parse-prefix-no-separators", "PV1" + b),
        parse_ok("parse-mixed-whitespace", "  pv1 " + "\t".join(b[i:i + 4] for i in range(0, 56, 4)) + "\r\n"),
        parse_ok("parse-ilo-mapping", ilo, comment="I, L → 1 and O → 0 (Crockford), any case"),
        parse_ok("parse-prefix-pvl", "pvl" + b, comment="prefix maps too: pvl → PV1"),
    ]

    def parse_err(name, kit, error, comment=None, **extra):
        return vec(name, dict({"op": "parse", "kit": kit}, **extra), None, error, comment=comment)

    def sub(syms, i, c):
        return syms[:i] + c + syms[i + 1:]

    # Single substitution in group 5 (symbol index 17), unique hint.
    for c in ALPHABET:
        if c != b[17] and hint(sub(b, 17, c)) == 5:
            typo5 = sub(b, 17, c)
            break
    else:
        raise SystemExit("no unique group-5 typo")
    # Neighbour swap inside group 3 (indices 9, 10).
    assert b[9] != b[10]
    sw = list(b)
    sw[9], sw[10] = sw[10], sw[9]
    swap3 = "".join(sw)
    assert hint(swap3) == 3, hint(swap3)
    # Checksum group typo.
    for c in ALPHABET:
        if c != b[54] and hint(sub(b, 54, c)) == 14:
            typo14 = sub(b, 54, c)
            break
    else:
        raise SystemExit("no unique group-14 typo")
    # Two typos in different groups: no single group explains it.
    for c in ALPHABET:
        two = sub(sub(b, 2, c), 30, "Z" if b[30] != "Z" else "Y")
        if c != b[2] and checksum(b32_decode_data(two[:52])) != two[52:] and hint(two) is None:
            break
    else:
        raise SystemExit("no two-typo case without a hint")
    # Last data symbol with nonzero pad bits; the checksum still matches the key.
    last = b[51]
    padbad = sub(b, 51, ALPHABET[ALPHABET.index(last) | 1])
    assert b32_data(rk)[51] == last

    v += [
        parse_err("parse-bad-checksum-group5", fmt(typo5), "recovery_bad_checksum", hint_group=5),
        parse_err("parse-bad-checksum-swap-group3", fmt(swap3), "recovery_bad_checksum", hint_group=3,
                  comment="two neighbours swapped"),
        parse_err("parse-bad-checksum-group14", fmt(typo14), "recovery_bad_checksum", hint_group=14,
                  comment="typo in the checksum group itself"),
        parse_err("parse-bad-checksum-two-typos", fmt(two), "recovery_bad_checksum", hint_group=None,
                  comment="two typos: no hint"),
        parse_err("parse-nonzero-pad", fmt(padbad), "recovery_nonzero_padding",
                  comment="key and checksum unchanged, only the 4 pad bits of symbol 52 set"),
        parse_err("parse-invalid-u", fmt(sub(b, 25, "U")), "recovery_invalid_char", invalid_group=7),
        parse_err("parse-invalid-star", fmt(sub(b, 0, "*")), "recovery_invalid_char", invalid_group=1),
        parse_err("parse-invalid-non-ascii", fmt(sub(b, 40, "É")), "recovery_invalid_char",
                  invalid_group=11),
        parse_err("parse-invalid-in-prefix", "PU1-" + fmt(b, prefix=False), "recovery_invalid_char",
                  invalid_group=None),
        parse_err("parse-invalid-and-short", fmt(b)[:-2] + "U", "recovery_invalid_char", invalid_group=None,
                  comment="length unknown, so no group"),
        parse_err("parse-too-short-55", fmt(b, prefix=False)[:-1], "recovery_wrong_length", symbols=55),
        parse_err("parse-60", fmt(b) + "0", "recovery_wrong_length", symbols=60),
        parse_err("parse-57", b + "0", "recovery_wrong_length", symbols=57),
        parse_err("parse-58", "PV" + b, "recovery_wrong_length", symbols=58),
        parse_err("parse-empty", "", "recovery_wrong_length", symbols=0),
        parse_err("parse-only-separators", " - - ", "recovery_wrong_length", symbols=0),
        parse_err("parse-bad-prefix", "PV2-" + fmt(b, prefix=False), "recovery_bad_prefix"),
        parse_err("parse-bad-prefix-other", "ABC" + b, "recovery_bad_prefix"),
    ]

    # Kit self-test (§7.4): a bundle_recovery made with libsodium, opened by the test's stand-in for
    # the key-bundle module (XChaCha20-Poly1305 with the §3.2 AD, then the Ed25519 public key check).
    epoch = 1

    def bundle_for(key, gen, label):
        wrap, _ = rk_derive(key, acct, gen)
        xwing_seed = synth(f"{label}-xwing-seed", 32)
        ed_seed = synth(f"{label}-ed25519-seed", 32)
        pt = b"\x01" + xwing_seed + ed_seed
        blob = bundle_recovery(wrap, acct, epoch, gen, pt, synth(f"{label}-nonce", 24))
        assert len(blob) == 105
        return blob, ed25519_pk(ed_seed)

    blob1, pk1 = bundle_for(rk, 1, "bundle-gen1")
    blob2, pk2 = bundle_for(rk_b, 2, "bundle-gen2")

    def st(name, kit, gen, blob, pk, committed, expected=None, error=None, comment=None):
        inputs = {"op": "self_test", "kit": kit, "account_id": hx(acct), "recovery_gen": gen,
                  "user_key_epoch": epoch, "bundle_recovery": hx(blob), "user_ed25519_pk": hx(pk)}
        if committed is not None:
            inputs["bundle_recovery_hash"] = hx(committed)
        return vec(name, inputs, expected, error, comment=comment)

    h1, h2 = hashlib.sha256(blob1).digest(), hashlib.sha256(blob2).digest()
    v += [
        st("self-test-ok", printed(rk), 1, blob1, pk1, h1, {"ok": True}),
        st("self-test-ok-uncommitted", printed(rk).lower(), 1, blob1, pk1, None, {"ok": True},
           comment="before the commit: no bundle_recovery_hash yet"),
        st("self-test-ok-gen2", printed(rk_b), 2, blob2, pk2, h2, {"ok": True}),
        st("self-test-old-kit", printed(rk), 2, blob2, pk2, h2, error="kit_self_test_failed",
           comment="kit of recovery_gen 1 against the gen-2 bundle"),
        st("self-test-wrong-gen", printed(rk), 2, blob1, pk1, h1, error="kit_self_test_failed",
           comment="right kit, but derived for another recovery_gen"),
        st("self-test-hash-mismatch", printed(rk), 1, blob1, pk1, h2, error="bundle_hash_mismatch"),
        st("self-test-pk-mismatch", printed(rk), 1, blob1, pk2, h1, error="kit_self_test_failed",
           comment="bundle opens but its Ed25519 key isn't the head's"),
        st("self-test-typo", fmt(typo5), 1, blob1, pk1, h1, error="recovery_bad_checksum"),
    ]
    write("recovery-key", "crypto.md §7.1–§7.4",
          "gen/kdf_vectors.py (cryptography HKDF, argon2-cffi, PyNaCl XChaCha20-Poly1305, hashlib)", v)


if __name__ == "__main__":
    gen_argon2id()
    gen_kdf_split()
    gen_recovery()
