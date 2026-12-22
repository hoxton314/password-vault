#!/usr/bin/env python3
"""Golden CBOR payloads for the data model (data-model.md §1-§4).

Independent of the Rust code under test: every positive payload is encoded by `cbor2` (Python), the
negative ones are written byte by byte below. Synthetic data only.

    python3 -m venv venv && venv/bin/pip install cbor2==6.2.1
    venv/bin/python gen_golden.py            # writes *.cbor + manifest.json next to this file

Field order inside each dict is the writer order the Rust encoder must reproduce (the CDDL order of
data-model.md, common fields first, unknown keys last); cbor2 keeps dict insertion order and encodes
integers, strings and byte strings in their shortest definite form, as ciborium does.

manifest.json lists every file with the item type, the part, the expected result ("ok" or a
`ModelError::code()`), and for "ok" files the round-trip rule:
  - "identical": decode, re-encode, same bytes;
  - "canonical:<file>": re-encoding gives the bytes of <file> (shuffled / indefinite-length input);
  - "value": re-encoding gives a payload that decodes to the same value (floats change width);
  - "read_only": decodes, but re-encoding is refused (`read_only`);
  - "encode_error:<code>": decodes, but re-encoding fails with <code>.
"""

import json
import os
import struct

import cbor2

HERE = os.path.dirname(os.path.abspath(__file__))

T0 = 1700000000000  # synthetic times, ms


def b(byte, n=16):
    return bytes([byte]) * n


def common(title, **extra):
    d = {"v": 1, "title": title, "created_at": T0, "updated_at": T0 + 1000}
    d.update(extra)
    return d


# ------------------------------------------------------------------------------------------------
# Positive payloads, one full example per item type and part.

LOGIN_OVERVIEW = {
    "v": 1,
    "title": "Example Mail",
    "folder_id": b(0xF0),
    "tags": ["work", "mail"],
    "favourite": True,
    "sensitive": True,
    "archived_at": T0 + 500,
    "trashed_at": T0 + 600,
    "created_at": T0,
    "updated_at": T0 + 1000,
    "updated_by": b(0xD1),
    "conflict_of": b(0xC0),
    "attachment_count": 1,
    "urls": [
        {"k": "web", "value": "https://mail.example.test/login", "mode": "host"},
        {"k": "web", "value": "example.test", "mode": "domain"},
        {"k": "android_app", "package": "test.example.mail", "cert_sha256": [b(0xAB, 32)]},
    ],
    "username": "user@example.test",
    "has_password": True,
    "password_updated_at": T0 + 900,
    "otp_kind": "totp",
    "passkeys": [
        {
            "credential_id": bytes([1, 2, 3, 4]),
            "rp_id": "example.test",
            "user_handle": b(0x09, 8),
            "user_name": "user@example.test",
            "user_display_name": "Synthetic User",
            "created_at": T0 + 100,
        }
    ],
    "rotation": {
        "needs_rotation": True,
        "reasons": ["imported", "weak"],
        "state": "in_progress",
        "sub_step": "candidate_saved",
        "has_candidate": True,
        "category_override": "email",
        "pinned": True,
        "change_url": "https://mail.example.test/settings/password",
        "generator_policy": {"length": 20, "symbols": False},
        "snooze_until": T0 + 100000,
        "retry_after": T0 + 200000,
        "attempt_count": 2,
        "closed_reason": "abandoned",
        "last_rotated_at": T0 - 10000000,
        "subtasks": {"totp_seed_exposed": True, "notes_review": False},
    },
    "source": {"kind": "apple", "imported_at": T0 - 1000},
    "allowed_frame_origins": [{"origin": "https://auth.example-cdn.test", "top": "example.test"}],
}

LOGIN_DETAILS = {
    "v": 1,
    "notes": "Synthetic note.\nLine two.",
    "custom_fields": [
        {"id": b(0xA1), "label": "Recovery email", "kind": "email", "value": "backup@example.test"},
        {"id": b(0xA2), "label": "PIN", "kind": "hidden", "value": "0000"},
    ],
    "attachments": [
        {
            "attachment_id": b(0xA7),
            "name": "backup-codes.txt",
            "mime": "text/plain",
            "size": 1234,
            "chunk_size": 65536,
            "blob_hash": b(0xB5, 32),
            "key": b(0x4B, 32),
            "added_at": T0 + 200,
        }
    ],
    "password": "synthetic-Pa55word!",
    "otp": {
        "kind": "totp",
        "secret": b"12345678901234567890",
        "alg": "sha1",
        "digits": 6,
        "period": 30,
        "issuer": "Example",
        "label": "user@example.test",
    },
    "passkey_secrets": [
        {
            "credential_id": bytes([1, 2, 3, 4]),
            "alg": -7,
            "private_key": bytes([0x30, 0x81, 0x87]) + bytes(8),
            "sign_count": 0,
            "backup_eligible": True,
            "backup_state": True,
            "last_used_at": T0 + 300,
        }
    ],
    "history": [
        {"password": "synthetic-old-2", "retired_at": T0 + 800, "reason": "edited", "via": "manual"},
        {"password": "synthetic-old-1", "retired_at": T0 - 10000000, "reason": "imported_conflict", "via": "import"},
    ],
    "rotation_secret": {
        "candidate": {
            "password": "synthetic-candidate",
            "generated_at": T0 + 50000,
            "attempt_id": b(0xE1),
            "origin": "https://mail.example.test",
        },
        "attempts": [
            {
                "attempt_id": b(0xE1),
                "started_at": T0 + 40000,
                "outcome": "in_progress",
                "via": "manual",
                "found_by": "well_known",
                "locating_ms": 1500,
                "note": "synthetic note",
            },
            {
                "attempt_id": b(0xE0),
                "started_at": T0 - 10000000,
                "ended_at": T0 - 9940000,
                "outcome": "site_broken",
                "via": "manual",
                "found_by": "by_hand",
            },
        ],
    },
}

LOGIN_OVERVIEW_MIN = {"v": 1, "title": "", "created_at": 0, "updated_at": 0, "has_password": False}
LOGIN_DETAILS_MIN = {"v": 1}

SECURE_NOTE_OVERVIEW = common("Synthetic note")
SECURE_NOTE_DETAILS = {"v": 1, "body": "# Heading\nSynthetic body."}

CARD_OVERVIEW = common(
    "Synthetic Visa", brand="visa", last4="4242", cardholder="Synthetic Holder", exp_month=8, exp_year=2028
)
CARD_DETAILS = {"v": 1, "number": "4242 4242 4242 4242", "cvv": "123", "pin": "0000", "valid_from": "01/24"}

IDENTITY_OVERVIEW = common("Synthetic Person", display_name="Synthetic Person", email="person@example.test")
IDENTITY_DETAILS = {
    "v": 1,
    "honorific": "Dr",
    "given_name": "Synthetic",
    "middle_name": "Q",
    "family_name": "Person",
    "birth_date": "1990-01-02",
    "emails": ["person@example.test", "alt@example.test"],
    "phones": ["+48 000 000 000"],
    "address": {
        "line1": "1 Example Street",
        "line2": "Flat 2",
        "city": "Exampleville",
        "region": "Region",
        "postal_code": "00-000",
        "country": "PL",
    },
    "company": "Example Corp",
    "national_id": "00000000000",
    "passport_no": "XX0000000",
    "licence_no": "L0000",
}

SSH_OVERVIEW = common(
    "Synthetic SSH key",
    key_type="ssh-ed25519",
    public_key="ssh-ed25519 AAAAsynthetic synthetic@example.test",
    fingerprint="SHA256:synthetic",
    comment="synthetic@example.test",
    agent={"expose": True, "confirm": "each_use", "allow_forwarded": False},
)
SSH_DETAILS = {
    "v": 1,
    "private_key": b"-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic\n-----END OPENSSH PRIVATE KEY-----\n",
    "passphrase": "synthetic-passphrase",
}

# keyring_secret (§2.10): attributes are written sorted by name (bytewise), the default content type
# "text/plain" is not written.
KEYRING_OVERVIEW = common(
    "Synthetic keyring item",
    attributes={
        "service": "example.test",
        "username": "synthetic",
        "xdg:schema": "org.freedesktop.Secret.Generic",
    },
)
KEYRING_OVERVIEW_MIN = common("Synthetic keyring item", attributes={})
KEYRING_DETAILS = {
    "v": 1,
    "notes": "synthetic note",
    "secret": b"\x00\xffsynthetic-secret-bytes",
    "content_type": "application/octet-stream",
}
KEYRING_DETAILS_MIN = {"v": 1, "secret": b"synthetic"}

FOLDER_OVERVIEW = common("Work", parent_id=b(0xF1), sort=-3)
FOLDER_DETAILS = {"v": 1}

VAULT_SETTINGS_OVERVIEW = common(
    "Personal",
    icon="lock",
    trash_retention_days=30,
    rotation={"daily_goal": 5, "agent_categories": ["email"]},
    account_policy_hint={"mp_max_age_s": 1209600},
)
VAULT_SETTINGS_DETAILS = {"v": 1, "hibp_decoy_key": b(0xDC, 32)}

ROTATION_LOG_OVERVIEW = common(
    "Agent session",
    started_at=T0,
    ended_at=T0 + 60000,
    item_count=3,
    outcome_counts={"rotated": 2, "site_broken": 1},
)
ROTATION_LOG_DETAILS = {
    "v": 1,
    "entries": [
        {
            "ts": T0 + 1,
            "handle": "h1",
            "item_id": b(0x11),
            "action": "fill",
            "frame_origin": "https://mail.example.test",
            "approval": "user",
            "result": "ok",
            "taint": [],
        }
    ],
}

# ------------------------------------------------------------------------------------------------
# Forward compatibility (§1.2): unknown keys last in every map, unknown enum values, raw elements.

LOGIN_OVERVIEW_FUTURE = {
    "v": 2,
    "min_reader": 1,
    "title": "Future item",
    "created_at": T0,
    "updated_at": T0 + 1000,
    "urls": [
        {"k": "web", "value": "https://a.example.test", "mode": "host", "future_flag": True},
        {"k": "ios_app", "bundle": "test.example"},  # unknown kind -> raw
        {"k": "web", "mode": "host"},  # missing value -> raw
        {"k": "web", "value": "https://b.example.test", "mode": "subdomain"},  # unknown mode -> inert
        {"k": "android_app", "package": "test.example", "cert_sha256": [bytes(31)]},  # bad digest -> raw
        "not-a-map",  # -> raw
    ],
    "has_password": True,
    "otp_kind": "steam",
    "rotation": {
        "needs_rotation": True,
        "reasons": ["leaked_in_2030"],
        "state": "waiting_for_email",
        "has_candidate": False,
        "attempt_count": 0,
        "future": [1, -2, {"deep": True}],
    },
    "source": {"kind": "future_app", "imported_at": 1, "file_hash": b"\x00"},
    "allowed_frame_origins": [
        {"origin": "https://f.example.test", "top": "example.test", "note": "x"},
        {"origin": "https://g.example.test"},  # missing top -> raw, inert
    ],
    "zz_future_top": {"nested": {"a": [1, -2, "x", b"y", None, 2**64 - 1, -(2**64)]}, 7: "int key"},
}

LOGIN_DETAILS_FUTURE = {
    "v": 1,
    "notes": "n",
    "custom_fields": [{"id": b(0xA3), "label": "L", "kind": "totp-seed", "value": "v", "color": "red"}],
    "password": "p",
    "otp": {"kind": "totp", "secret": b"0123456789", "alg": "sha3-256", "digits": 9, "period": 0, "issuer": "I", "future": 1},
    "history": [{"password": "h", "retired_at": 1, "reason": "breach_reset", "via": "browser", "extra_hist": True}],
    "rotation_secret": {
        "attempts": [
            {"attempt_id": b(0xE2), "started_at": 1, "outcome": "x", "via": "robot", "found_by": "oracle", "more": 1}
        ],
        "rest": 1,
    },
    "secret_future": b"\xde\xad",
}

SSH_OVERVIEW_FUTURE = common(
    "SSH future",
    key_type="ssh-ed25519",
    public_key="ssh-ed25519 AAAAsynthetic",
    fingerprint="SHA256:synthetic",
    agent={"expose": False, "confirm": "per_hour", "allow_forwarded": False, "hw_only": True},
)

LOGIN_OVERVIEW_FLOAT = dict(LOGIN_OVERVIEW_MIN, zz_float=1.5, zz_nan_free=[0.25, -1e300])

LOGIN_OVERVIEW_MIN_READER_2 = {"v": 2, "min_reader": 2, "title": "Newer", "created_at": 0, "updated_at": 0, "has_password": False}
LOGIN_OVERVIEW_V3 = {"v": 3, "title": "Newer", "created_at": 0, "updated_at": 0, "has_password": False}

UNKNOWN_TYPE_OVERVIEW = common("Experimental", widget={"a": 1})
UNKNOWN_TYPE_DETAILS = {"v": 1, "notes": "n", "blob": b"\x01"}

# A newer writer may relax a v1 limit; a v2 part is read leniently.
TITLE_257 = "t" * 257
LOGIN_OVERVIEW_V2_LONG_TITLE = {"v": 2, "min_reader": 1, "title": TITLE_257, "created_at": 0, "updated_at": 0, "has_password": False}

# ------------------------------------------------------------------------------------------------
# Hand-built encodings.


def reverse_keys(o):
    """Same value, every map's keys in reverse order (decoders accept any order)."""
    if isinstance(o, dict):
        # generator_policy is an opaque map whose order the reader keeps as is.
        return {k: (o[k] if k == "generator_policy" else reverse_keys(o[k])) for k in reversed(list(o.keys()))}
    if isinstance(o, list):
        return [reverse_keys(x) for x in o]
    return o


def indefinite(o):
    """Encode with indefinite-length maps, arrays and (chunked) strings."""
    if isinstance(o, dict):
        return b"\xbf" + b"".join(indefinite(k) + indefinite(v) for k, v in o.items()) + b"\xff"
    if isinstance(o, list):
        return b"\x9f" + b"".join(indefinite(x) for x in o) + b"\xff"
    if isinstance(o, str) and len(o) >= 2:
        h = len(o) // 2
        return b"\x7f" + cbor2.dumps(o[:h]) + cbor2.dumps(o[h:]) + b"\xff"
    if isinstance(o, bytes) and len(o) >= 2:
        h = len(o) // 2
        return b"\x5f" + cbor2.dumps(o[:h]) + cbor2.dumps(o[h:]) + b"\xff"
    return cbor2.dumps(o)


def tstr(s):
    return cbor2.dumps(s)


def map_raw(pairs):
    """A definite map from already-encoded (key, value) byte pairs (allows duplicates)."""
    n = len(pairs)
    assert n < 24
    return bytes([0xA0 + n]) + b"".join(k + v for k, v in pairs)


def min_pairs(title=tstr("x")):
    return [
        (tstr("v"), cbor2.dumps(1)),
        (tstr("title"), title),
        (tstr("created_at"), cbor2.dumps(0)),
        (tstr("updated_at"), cbor2.dumps(0)),
        (tstr("has_password"), cbor2.dumps(False)),
    ]


def with_pair(pairs, key, enc):
    return pairs + [(tstr(key), enc)]


def replace(d, **kw):
    out = dict(d)
    out.update(kw)
    return out


def login_min_with_urls(urls):
    """LOGIN_OVERVIEW_MIN with `urls`, in writer order (urls before has_password)."""
    return {"v": 1, "title": "", "created_at": 0, "updated_at": 0, "urls": urls, "has_password": False}


def sized_overview(total):
    """A valid login overview whose payload is exactly `total` bytes (padding in an unknown bstr)."""
    for pad in range(total, -1, -1):
        enc = cbor2.dumps(dict(LOGIN_OVERVIEW_MIN, zz_pad=bytes(pad)))
        if len(enc) == total:
            return enc
        if len(enc) < total:
            break
    raise SystemExit(f"cannot size {total}")


def deep(n):
    """n nested single-element arrays."""
    return b"\x81" * (n - 1) + b"\x80"


LOGIN, NOTE, CARD, IDENT, SSH, KEYRING, FOLDER, VSET, RLOG = 1, 2, 3, 4, 5, 6, 0x100, 0x101, 0x102
UNKNOWN = 0x8001

cases = []


def emit(name, item_type, part, data, expect="ok", roundtrip=None):
    with open(os.path.join(HERE, name + ".cbor"), "wb") as f:
        f.write(data)
    cases.append(
        {"file": name + ".cbor", "item_type": item_type, "part": part, "expect": expect, "roundtrip": roundtrip}
    )


def main():
    # Positive, byte-identical round trip.
    for name, t, part, d in [
        ("login_overview", LOGIN, "overview", LOGIN_OVERVIEW),
        ("login_details", LOGIN, "details", LOGIN_DETAILS),
        ("login_overview_min", LOGIN, "overview", LOGIN_OVERVIEW_MIN),
        ("login_details_min", LOGIN, "details", LOGIN_DETAILS_MIN),
        ("secure_note_overview", NOTE, "overview", SECURE_NOTE_OVERVIEW),
        ("secure_note_details", NOTE, "details", SECURE_NOTE_DETAILS),
        ("card_overview", CARD, "overview", CARD_OVERVIEW),
        ("card_details", CARD, "details", CARD_DETAILS),
        ("identity_overview", IDENT, "overview", IDENTITY_OVERVIEW),
        ("identity_details", IDENT, "details", IDENTITY_DETAILS),
        ("ssh_key_overview", SSH, "overview", SSH_OVERVIEW),
        ("ssh_key_details", SSH, "details", SSH_DETAILS),
        ("folder_overview", FOLDER, "overview", FOLDER_OVERVIEW),
        ("folder_details", FOLDER, "details", FOLDER_DETAILS),
        ("vault_settings_overview", VSET, "overview", VAULT_SETTINGS_OVERVIEW),
        ("vault_settings_details", VSET, "details", VAULT_SETTINGS_DETAILS),
        ("rotation_log_overview", RLOG, "overview", ROTATION_LOG_OVERVIEW),
        ("rotation_log_details", RLOG, "details", ROTATION_LOG_DETAILS),
        ("login_overview_future", LOGIN, "overview", LOGIN_OVERVIEW_FUTURE),
        ("login_details_future", LOGIN, "details", LOGIN_DETAILS_FUTURE),
        ("ssh_key_overview_future", SSH, "overview", SSH_OVERVIEW_FUTURE),
        ("keyring_secret_overview", KEYRING, "overview", KEYRING_OVERVIEW),
        ("keyring_secret_overview_min", KEYRING, "overview", KEYRING_OVERVIEW_MIN),
        ("keyring_secret_details", KEYRING, "details", KEYRING_DETAILS),
        ("keyring_secret_details_min", KEYRING, "details", KEYRING_DETAILS_MIN),
    ]:
        emit(name, t, part, cbor2.dumps(d), roundtrip="identical")

    # Same values in another order / encoding: re-encoding gives the canonical file.
    emit("login_overview_shuffled", LOGIN, "overview", cbor2.dumps(reverse_keys(LOGIN_OVERVIEW)),
         roundtrip="canonical:login_overview.cbor")
    emit("login_details_shuffled", LOGIN, "details", cbor2.dumps(reverse_keys(LOGIN_DETAILS)),
         roundtrip="canonical:login_details.cbor")
    emit("login_overview_indefinite", LOGIN, "overview", indefinite(LOGIN_OVERVIEW),
         roundtrip="canonical:login_overview.cbor")
    emit("login_details_indefinite", LOGIN, "details", indefinite(LOGIN_DETAILS),
         roundtrip="canonical:login_details.cbor")
    # Absent defaults are written explicitly: mode "host", otp alg/digits, agent policy fields.
    emit("login_overview_defaults_absent", LOGIN, "overview",
         cbor2.dumps(login_min_with_urls([{"k": "web", "value": "example.test"}])),
         roundtrip="canonical:login_overview_defaults_written.cbor")
    emit("login_overview_defaults_written", LOGIN, "overview",
         cbor2.dumps(login_min_with_urls([{"k": "web", "value": "example.test", "mode": "host"}])),
         roundtrip="identical")
    emit("ssh_key_overview_agent_empty", SSH, "overview", cbor2.dumps(replace(SSH_OVERVIEW, agent={})),
         roundtrip="canonical:ssh_key_overview.cbor")

    emit("keyring_secret_overview_shuffled", KEYRING, "overview", cbor2.dumps(reverse_keys(KEYRING_OVERVIEW)),
         roundtrip="canonical:keyring_secret_overview.cbor")
    emit("keyring_secret_details_default_written", KEYRING, "details",
         cbor2.dumps(replace(KEYRING_DETAILS_MIN, content_type="text/plain")),
         roundtrip="canonical:keyring_secret_details_min.cbor")

    emit("login_overview_float", LOGIN, "overview", cbor2.dumps(LOGIN_OVERVIEW_FLOAT), roundtrip="value")
    emit("login_overview_min_reader_2", LOGIN, "overview", cbor2.dumps(LOGIN_OVERVIEW_MIN_READER_2),
         roundtrip="read_only")
    emit("login_overview_v3", LOGIN, "overview", cbor2.dumps(LOGIN_OVERVIEW_V3), roundtrip="read_only")
    emit("unknown_type_overview", UNKNOWN, "overview", cbor2.dumps(UNKNOWN_TYPE_OVERVIEW), roundtrip="read_only")
    emit("unknown_type_details", UNKNOWN, "details", cbor2.dumps(UNKNOWN_TYPE_DETAILS), roundtrip="read_only")
    # Read leniently (newer part), but this v1 writer still enforces its own limits on write.
    emit("login_overview_v2_long_title", LOGIN, "overview", cbor2.dumps(LOGIN_OVERVIEW_V2_LONG_TITLE),
         roundtrip="encode_error:invalid_value")
    emit("overview_at_limit", LOGIN, "overview", sized_overview(65276), roundtrip="identical")

    # Negative: rejected by every reader.
    full = cbor2.dumps(LOGIN_OVERVIEW)
    neg = [
        ("neg_trailing", LOGIN, "overview", full + b"\x00", "trailing_bytes"),
        ("neg_truncated", LOGIN, "overview", full[:-1], "malformed"),
        ("neg_empty", LOGIN, "overview", b"", "malformed"),
        ("neg_not_a_map", LOGIN, "overview", cbor2.dumps([1]), "not_a_map"),
        ("neg_dup_top", LOGIN, "overview", map_raw(min_pairs() + [(tstr("title"), tstr("y"))]), "duplicate_key"),
        ("neg_dup_nested", LOGIN, "overview",
         map_raw(with_pair(min_pairs(), "zz", map_raw([(tstr("a"), b"\x01"), (tstr("a"), b"\x01")]))),
         "duplicate_key"),
        ("neg_dup_int_key", LOGIN, "overview",
         map_raw(with_pair(min_pairs(), "zz", map_raw([(b"\x01", b"\x01"), (b"\x01", b"\x02")]))),
         "duplicate_key"),
        ("neg_tag_title", LOGIN, "overview", map_raw(min_pairs(title=b"\xc0" + tstr("2026-01-01T00:00:00Z"))),
         "tag_not_allowed"),
        ("neg_bignum_in_extra", LOGIN, "overview",
         map_raw(with_pair(min_pairs(), "zz", b"\xc2\x41\x01")), "tag_not_allowed"),
        ("neg_undefined", LOGIN, "overview", map_raw(with_pair(min_pairs(), "favourite", b"\xf7")),
         "simple_not_allowed"),
        ("neg_simple_16", LOGIN, "overview", map_raw(with_pair(min_pairs(), "zz", b"\xf0")),
         "simple_not_allowed"),
        ("neg_deep_33", LOGIN, "overview", map_raw(with_pair(min_pairs(), "zz", deep(32))), "too_deep"),
        ("neg_deep_indefinite", LOGIN, "overview",
         map_raw(with_pair(min_pairs(), "zz", b"\x9f" * 40 + b"\xff" * 40)), "too_deep"),
        ("neg_bad_utf8", LOGIN, "overview", map_raw(min_pairs(title=b"\x62\xc3\x28")), "malformed"),
        ("neg_reserved_ai", LOGIN, "overview", map_raw(with_pair(min_pairs(), "zz", b"\x1c")), "malformed"),
        ("neg_huge_count", LOGIN, "overview",
         map_raw(with_pair(min_pairs(), "zz", b"\x9b" + b"\xff" * 8)), "malformed"),
        ("neg_huge_bstr", LOGIN, "overview",
         map_raw(with_pair(min_pairs(), "zz", b"\x5b" + b"\x7f" + b"\xff" * 7)), "malformed"),
        ("neg_non_text_key", LOGIN, "overview", map_raw(min_pairs() + [(b"\x01", b"\x02")]), "non_text_key"),
        ("neg_missing_v", LOGIN, "overview", cbor2.dumps({k: v for k, v in LOGIN_OVERVIEW_MIN.items() if k != "v"}),
         "missing_field"),
        ("neg_v0", LOGIN, "overview", cbor2.dumps(replace(LOGIN_OVERVIEW_MIN, v=0)), "unsupported_version"),
        ("neg_missing_title", LOGIN, "overview",
         cbor2.dumps({k: v for k, v in LOGIN_OVERVIEW_MIN.items() if k != "title"}), "missing_field"),
        ("neg_missing_has_password", LOGIN, "overview",
         cbor2.dumps({k: v for k, v in LOGIN_OVERVIEW_MIN.items() if k != "has_password"}), "missing_field"),
        ("neg_created_at_text", LOGIN, "overview", cbor2.dumps(replace(LOGIN_OVERVIEW_MIN, created_at="0")),
         "wrong_type"),
        ("neg_created_at_negative", LOGIN, "overview", cbor2.dumps(replace(LOGIN_OVERVIEW_MIN, created_at=-1)),
         "wrong_type"),
        ("neg_created_at_too_big", LOGIN, "overview",
         map_raw([(k, v) for k, v in min_pairs() if k != tstr("created_at")]
                 + [(tstr("created_at"), b"\x3b" + b"\xff" * 8)]), "wrong_type"),
        ("neg_folder_id_15", LOGIN, "overview", cbor2.dumps(replace(LOGIN_OVERVIEW_MIN, folder_id=bytes(15))),
         "invalid_value"),
        ("neg_title_257", LOGIN, "overview", cbor2.dumps(replace(LOGIN_OVERVIEW_MIN, title=TITLE_257)),
         "invalid_value"),
        ("neg_tags_33", LOGIN, "overview",
         cbor2.dumps(replace(LOGIN_OVERVIEW_MIN, tags=[f"t{i}" for i in range(33)])), "invalid_value"),
        ("neg_tags_case_dup", LOGIN, "overview", cbor2.dumps(replace(LOGIN_OVERVIEW_MIN, tags=["Work", "work"])),
         "invalid_value"),
        ("neg_tag_untrimmed", LOGIN, "overview", cbor2.dumps(replace(LOGIN_OVERVIEW_MIN, tags=[" work"])),
         "invalid_value"),
        ("neg_urls_not_list", LOGIN, "overview", cbor2.dumps(replace(LOGIN_OVERVIEW_MIN, urls={"k": "web"})),
         "wrong_type"),
        ("neg_rotation_missing_state", LOGIN, "overview",
         cbor2.dumps(replace(LOGIN_OVERVIEW_MIN, rotation={"needs_rotation": True, "reasons": [],
                                                           "has_candidate": False, "attempt_count": 0})),
         "missing_field"),
        ("neg_card_exp_month_13", CARD, "overview", cbor2.dumps(replace(CARD_OVERVIEW, exp_month=13)),
         "invalid_value"),
        ("neg_card_missing_last4", CARD, "overview",
         cbor2.dumps({k: v for k, v in CARD_OVERVIEW.items() if k != "last4"}), "missing_field"),
        ("neg_ssh_missing_agent", SSH, "overview",
         cbor2.dumps({k: v for k, v in SSH_OVERVIEW.items() if k != "agent"}), "missing_field"),
        ("neg_retention_0", VSET, "overview", cbor2.dumps(replace(VAULT_SETTINGS_OVERVIEW, trash_retention_days=0)),
         "invalid_value"),
        ("neg_retention_366", VSET, "overview",
         cbor2.dumps(replace(VAULT_SETTINGS_OVERVIEW, trash_retention_days=366)), "invalid_value"),
        ("neg_overview_too_large", LOGIN, "overview", sized_overview(65277), "too_large"),
        ("neg_blob_hash_31", LOGIN, "details",
         cbor2.dumps(replace(LOGIN_DETAILS, attachments=[replace(LOGIN_DETAILS["attachments"][0],
                                                                  blob_hash=bytes(31))])), "invalid_value"),
        ("neg_attachment_too_big", LOGIN, "details",
         cbor2.dumps(replace(LOGIN_DETAILS, attachments=[replace(LOGIN_DETAILS["attachments"][0],
                                                                  size=256 * 1024 * 1024 + 1)])), "invalid_value"),
        ("neg_chunk_size_0", LOGIN, "details",
         cbor2.dumps(replace(LOGIN_DETAILS, attachments=[replace(LOGIN_DETAILS["attachments"][0],
                                                                  chunk_size=0)])), "invalid_value"),
        ("neg_custom_field_dup_id", LOGIN, "details",
         cbor2.dumps(replace(LOGIN_DETAILS, custom_fields=[LOGIN_DETAILS["custom_fields"][0]] * 2)),
         "invalid_value"),
        ("neg_history_101", LOGIN, "details",
         cbor2.dumps(replace(LOGIN_DETAILS_MIN, history=[{"password": "h", "retired_at": i, "reason": "edited"}
                                                         for i in range(101)])), "invalid_value"),
        ("neg_attempts_51", LOGIN, "details",
         cbor2.dumps(replace(LOGIN_DETAILS_MIN, rotation_secret={"attempts": [
             {"attempt_id": b(0xE3), "started_at": i, "outcome": "x", "via": "manual"} for i in range(51)]})),
         "invalid_value"),
        ("neg_otp_secret_text", LOGIN, "details",
         cbor2.dumps(replace(LOGIN_DETAILS, otp=replace(LOGIN_DETAILS["otp"], secret="JBSWY3DP"))), "wrong_type"),
        ("neg_password_bytes", LOGIN, "details", cbor2.dumps(replace(LOGIN_DETAILS_MIN, password=b"pw")),
         "wrong_type"),
        ("neg_hibp_key_31", VSET, "details", cbor2.dumps({"v": 1, "hibp_decoy_key": bytes(31)}), "invalid_value"),
        ("neg_note_missing_body", NOTE, "details", cbor2.dumps({"v": 1}), "missing_field"),
        ("neg_card_missing_number", CARD, "details", cbor2.dumps({"v": 1, "cvv": "1"}), "missing_field"),
        ("neg_country_lower", IDENT, "details",
         cbor2.dumps(replace(IDENTITY_DETAILS, address=replace(IDENTITY_DETAILS["address"], country="pl"))),
         "invalid_value"),
        ("neg_rotation_log_entry_not_map", RLOG, "details", cbor2.dumps({"v": 1, "entries": [1]}), "not_a_map"),
        ("neg_ssh_private_key_text", SSH, "details", cbor2.dumps({"v": 1, "private_key": "k"}), "wrong_type"),
        ("neg_keyring_missing_attributes", KEYRING, "overview",
         cbor2.dumps({k: v for k, v in KEYRING_OVERVIEW.items() if k != "attributes"}), "missing_field"),
        ("neg_keyring_attributes_list", KEYRING, "overview",
         cbor2.dumps(replace(KEYRING_OVERVIEW, attributes=["service"])), "not_a_map"),
        ("neg_keyring_attr_value_int", KEYRING, "overview",
         cbor2.dumps(replace(KEYRING_OVERVIEW, attributes={"port": 22})), "wrong_type"),
        ("neg_keyring_attr_int_key", KEYRING, "overview",
         cbor2.dumps(replace(KEYRING_OVERVIEW, attributes={1: "x"})), "non_text_key"),
        ("neg_keyring_attrs_65", KEYRING, "overview",
         cbor2.dumps(replace(KEYRING_OVERVIEW, attributes={f"a{i:02}": "x" for i in range(65)})), "invalid_value"),
        ("neg_keyring_attr_name_257", KEYRING, "overview",
         cbor2.dumps(replace(KEYRING_OVERVIEW, attributes={"n" * 257: "x"})), "invalid_value"),
        ("neg_keyring_attr_value_1025", KEYRING, "overview",
         cbor2.dumps(replace(KEYRING_OVERVIEW, attributes={"service": "x" * 1025})), "invalid_value"),
        ("neg_keyring_missing_secret", KEYRING, "details", cbor2.dumps({"v": 1}), "missing_field"),
        ("neg_keyring_secret_text", KEYRING, "details", cbor2.dumps({"v": 1, "secret": "s"}), "wrong_type"),
        ("neg_keyring_content_type_bytes", KEYRING, "details",
         cbor2.dumps({"v": 1, "secret": b"s", "content_type": b"text/plain"}), "wrong_type"),
        ("neg_keyring_content_type_257", KEYRING, "details",
         cbor2.dumps({"v": 1, "secret": b"s", "content_type": "t" * 257}), "invalid_value"),
    ]
    for name, t, part, data, code in neg:
        emit(name, t, part, data, expect=code)

    with open(os.path.join(HERE, "manifest.json"), "w") as f:
        json.dump({"generator": "gen_golden.py", "cbor2": "6.2.1", "cases": cases}, f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main()
