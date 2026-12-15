#!/usr/bin/env python3
"""Generates ../totp.json: HOTP (RFC 4226), TOTP (RFC 6238) and otpauth:// URI vectors.

Independent of the Rust code under test (brief: no circular vectors):
- RFC 4226 Appendix D and RFC 6238 Appendix B codes are copied from the RFCs and re-checked here with
  Python's own `hmac`/`hashlib`.
- Extra codes (6/7 digits, URI end-to-end) are computed with `hmac`/`hashlib` only.
- URI vectors: the decoded secret comes from `base64.b32decode`; the other expected fields follow the
  Key URI format rules written out in src/otp/uri.rs, by hand.
- Negative cases are hand-written.

Run: python3 -I otp_totp.py > ../totp.json   (stdlib only)
"""

import base64
import hashlib
import hmac
import json
import struct

ALGS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha512": hashlib.sha512}


def hotp(key: bytes, counter: int, digits: int, alg: str) -> str:
    mac = hmac.new(key, struct.pack(">Q", counter), ALGS[alg]).digest()
    off = mac[-1] & 0x0F
    val = struct.unpack(">I", mac[off : off + 4])[0] & 0x7FFFFFFF
    return str(val % 10**digits).zfill(digits)


def b32(s: str) -> bytes:
    s = s.upper()
    s += "=" * (-len(s) % 8)
    return base64.b32decode(s)


SEED20 = b"12345678901234567890"
SEED32 = b"12345678901234567890123456789012"
SEED64 = b"1234567890" * 6 + b"1234"
SEEDS = {"sha1": SEED20, "sha256": SEED32, "sha512": SEED64}

# RFC 4226 Appendix D (count -> HOTP, 6 digits, SHA-1, SEED20).
RFC4226 = ["755224", "287082", "359152", "969429", "338314",
           "254676", "287922", "162583", "399871", "520489"]

# RFC 6238 Appendix B (time -> {alg: TOTP}, 8 digits, period 30).
RFC6238 = [
    (59, {"sha1": "94287082", "sha256": "46119246", "sha512": "90693936"}),
    (1111111109, {"sha1": "07081804", "sha256": "68084774", "sha512": "25091201"}),
    (1111111111, {"sha1": "14050471", "sha256": "67062674", "sha512": "99943326"}),
    (1234567890, {"sha1": "89005924", "sha256": "91819424", "sha512": "93441116"}),
    (2000000000, {"sha1": "69279037", "sha256": "90698825", "sha512": "38618901"}),
    (20000000000, {"sha1": "65353130", "sha256": "77737706", "sha512": "47863826"}),
]

vectors = []


def add(name, inputs, expected=None, error=None, comment=None):
    v = {"name": name}
    if comment:
        v["comment"] = comment
    v["inputs"] = inputs
    v["rng"] = []
    v["expected"] = expected
    v["error"] = error
    vectors.append(v)


for count, code in enumerate(RFC4226):
    assert hotp(SEED20, count, 6, "sha1") == code
    add(f"rfc4226-d-count-{count}",
        {"op": "hotp", "secret": SEED20.hex(), "algorithm": "sha1", "digits": 6, "counter": count},
        {"code": code}, comment="RFC 4226 Appendix D")

for t, codes in RFC6238:
    for alg, code in codes.items():
        assert hotp(SEEDS[alg], t // 30, 8, alg) == code
        add(f"rfc6238-b-{alg}-{t}",
            {"op": "totp", "secret": SEEDS[alg].hex(), "algorithm": alg, "digits": 8,
             "period": 30, "time": t},
            {"code": code}, comment="RFC 6238 Appendix B")

# Extra: other digit counts and periods (codes from Python hmac).
for alg, digits, period, t in [("sha1", 6, 30, 1700000000), ("sha256", 7, 60, 1700000059),
                               ("sha512", 6, 15, 0), ("sha1", 8, 3600, 4102444800)]:
    add(f"extra-{alg}-{digits}d-{period}s-{t}",
        {"op": "totp", "secret": SEEDS[alg].hex(), "algorithm": alg, "digits": digits,
         "period": period, "time": t},
        {"code": hotp(SEEDS[alg], t // period, digits, alg)})

# otpauth:// URIs. Synthetic secrets only.
K1 = "JBSWY3DPEHPK3PXP"  # 10 bytes, the shortest accepted seed
K2 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
K3 = "ONSWG4TFORPXI33UOBPXIZLTORPWWZLZEEQSCIJB"  # 25 bytes


def uri_ok(name, uri, kind, secret, alg="sha1", digits=6, period=30, counter=None,
           issuer=None, label=None, time=1700000000, comment=None):
    key = b32(secret)
    exp = {"kind": kind, "secret": key.hex(), "algorithm": alg, "digits": digits,
           "issuer": issuer, "label": label}
    if kind == "totp":
        exp["period"] = period
        exp["code"] = hotp(key, time // period, digits, alg)
    else:
        exp["counter"] = counter
        exp["code"] = hotp(key, counter, digits, alg)
    add(name, {"op": "uri", "uri": uri, "time": time}, exp, comment=comment)


uri_ok("uri-minimal", f"otpauth://totp/alice?secret={K1}", "totp", K1, label="alice")
uri_ok("uri-full-totp",
       f"otpauth://totp/Example%20Co:alice%40example.test?secret={K2}&issuer=Example%20Co"
       f"&algorithm=SHA256&digits=8&period=60",
       "totp", K2, alg="sha256", digits=8, period=60, issuer="Example Co",
       label="alice@example.test")
uri_ok("uri-sha512-7-digits", f"otpauth://totp/x?algorithm=sha512&digits=7&secret={K3}",
       "totp", K3, alg="sha512", digits=7, label="x")
uri_ok("uri-case-insensitive-scheme-type-keys-secret",
       f"OTPAuth://TOTP/x?SECRET={K2.lower()}&Algorithm=Sha1", "totp", K2, label="x")
uri_ok("uri-25-byte-secret",
       f"otpauth://totp/x?secret={K3}", "totp", K3, label="x",
       comment="25 bytes = 40 symbols, no padding needed")
uri_ok("uri-padding",
       "otpauth://totp/x?secret=MFRGGZDFMZTWQ2LKNM%3D%3D%3D%3D%3D%3D", "totp",
       "MFRGGZDFMZTWQ2LKNM", label="x", comment="11 bytes; padding sent as %3D")
uri_ok("uri-issuer-param-wins", f"otpauth://totp/Old%20Name:%20bob?secret={K2}&issuer=New+Name",
       "totp", K2, issuer="New Name", label="bob",
       comment="query '+' is a space; spaces after the label colon are dropped")
uri_ok("uri-issuer-from-label", f"otpauth://totp/Prefix:carol?secret={K2}", "totp", K2,
       issuer="Prefix", label="carol")
uri_ok("uri-unknown-params-ignored",
       f"otpauth://totp/x?secret={K2}&image=https%3A%2F%2Fexample.test%2Fi.png&color=00ff00",
       "totp", K2, label="x")
uri_ok("uri-hotp", f"otpauth://hotp/Example:dave?secret={K2}&counter=7&issuer=Example",
       "hotp", K2, counter=7, issuer="Example", label="dave")
uri_ok("uri-empty-label", f"otpauth://totp/?secret={K2}&issuer=Only", "totp", K2,
       issuer="Only", label=None)


def uri_err(name, uri, code, comment=None):
    add(name, {"op": "uri", "uri": uri}, error=code, comment=comment)


uri_err("uri-err-scheme", f"https://totp/x?secret={K2}", "malformed")
uri_err("uri-err-no-label-slash", f"otpauth://totp?secret={K2}", "malformed")
uri_err("uri-err-fragment", f"otpauth://totp/x?secret={K2}#x", "malformed")
uri_err("uri-err-param-without-value", f"otpauth://totp/x?secret={K2}&period", "malformed")
uri_err("uri-err-type", f"otpauth://motp/x?secret={K2}", "unknown_type")
uri_err("uri-err-missing-secret", "otpauth://totp/x?issuer=Example", "missing_secret")
uri_err("uri-err-empty-secret", "otpauth://totp/x?secret=", "secret_length")
uri_err("uri-err-short-secret", "otpauth://totp/x?secret=GEZDGNBVGY3TQOI", "secret_length",
        comment="9 bytes")
uri_err("uri-err-bad-base32-symbol", "otpauth://totp/x?secret=GEZDGNBVGY3TQOJ1", "bad_base32")
uri_err("uri-err-bad-base32-length", "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQG", "bad_base32",
        comment="17 symbols: 1 mod 8 is never Base32")
uri_err("uri-err-wrong-padding", "otpauth://totp/x?secret=MFRGGZDFMZTWQ2LKNM%3D%3D", "bad_base32")
uri_err("uri-err-space-in-secret", "otpauth://totp/x?secret=GEZD%20GNBVGY3TQOJQ", "bad_base32")
uri_err("uri-err-duplicate-secret", f"otpauth://totp/x?secret={K2}&secret={K1}",
        "duplicate_parameter")
uri_err("uri-err-duplicate-digits", f"otpauth://totp/x?secret={K2}&digits=6&DIGITS=8",
        "duplicate_parameter")
uri_err("uri-err-algorithm", f"otpauth://totp/x?secret={K2}&algorithm=MD5", "bad_algorithm")
uri_err("uri-err-algorithm-dash", f"otpauth://totp/x?secret={K2}&algorithm=SHA-256",
        "bad_algorithm")
uri_err("uri-err-digits-5", f"otpauth://totp/x?secret={K2}&digits=5", "bad_digits")
uri_err("uri-err-digits-9", f"otpauth://totp/x?secret={K2}&digits=9", "bad_digits")
uri_err("uri-err-digits-text", f"otpauth://totp/x?secret={K2}&digits=six", "bad_digits")
uri_err("uri-err-period-0", f"otpauth://totp/x?secret={K2}&period=0", "bad_period")
uri_err("uri-err-period-huge", f"otpauth://totp/x?secret={K2}&period=3601", "bad_period")
uri_err("uri-err-period-negative", f"otpauth://totp/x?secret={K2}&period=-30", "bad_period")
uri_err("uri-err-hotp-no-counter", f"otpauth://hotp/x?secret={K2}", "missing_counter")
uri_err("uri-err-hotp-bad-counter", f"otpauth://hotp/x?secret={K2}&counter=1e3", "bad_counter")
uri_err("uri-err-steam-encoder", f"otpauth://totp/Steam:x?secret={K2}&encoder=steam",
        "unsupported_encoder", comment="Steam Guard's 5-character alphabet: refuse, never show wrong codes")
uri_err("uri-err-bad-escape", f"otpauth://totp/a%2?secret={K2}", "bad_encoding")
uri_err("uri-err-not-utf8", f"otpauth://totp/%C3%28?secret={K2}", "bad_encoding")

doc = {
    "construction": "totp",
    "spec": "data-model.md §2",
    "version": 1,
    "source": "RFC 4226 Appendix D, RFC 6238 Appendix B; others from tests/vectors/gen/otp_totp.py "
              "(Python hmac/hashlib/base64)",
    "vectors": vectors,
}
print(json.dumps(doc, indent=1, ensure_ascii=False))
