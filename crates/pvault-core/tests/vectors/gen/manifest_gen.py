#!/usr/bin/env python3
"""Independent generator for manifest.json, manifest-epoch.json and manifest-restore.json
(crypto.md §5, §13).

Written from the spec, not from the Rust code: byte layouts from crypto.md §5.1 / §4.1 / §1.1,
Ed25519 from `cryptography` (RFC 8032, deterministic), SHA-256 from `hashlib`. Every `expected` value
(encodings, signatures, manifest hashes, record hashes, the HWMs a device must end at) is computed
here. Error codes of negative vectors are written by hand.

Usage:  python3 -I manifest_gen.py <output dir>      (needs `cryptography`, see manifest_requirements.txt)

All data is synthetic: seeds, public keys, blobs and items are derived from fixed labels.

Vector format (tests/manifest*.rs):
  inputs.op = "record_hash" | "account_manifest" | "key_transition" | "vault_manifest" | "scenario"
  scenario: inputs.account_id, inputs.steps = [step, ...]; every step but the last must succeed, the
  vector's `error` (if any) applies to the last step; `expected` describes the state after it.
  step.op = "sync" (default) | "state" | "reanchor_point" | "manual_reanchor" | "prepare_restore".
  "sync", "reanchor_point" and "manual_reanchor" carry "now_ms", the device clock (crypto.md §5.6:
  the automatic vault re-anchor needs the last verified sync of the vault to be older than the
  180-day retention window).
  "state" sets the device's verifier state directly (the state an honest full sync would leave; used
  as the first step of negative vectors).
  `expected` pins the whole persisted state the device must end at: account HWM, current_epoch,
  recovery_gen, epoch_keys, transitions, last_restore, restore_notice, and per vault the HWM,
  signer_epoch, newest checkpoint and last_verified_ms; plus the events in order. The model below
  (`device_state`) derives it from the honest world, independently of the Rust verifier. To keep the files small, a sync step omitting
  "account_head" means the last element of "account_chain" (same for a vault's "head"), and omitting
  "user_kem_pk" means the head's own `user_kem_pk` (the key-mismatch vectors give it explicitly).
  Grants are 48 B synthetic stand-ins (the manifest only hashes them).
"""

import copy
import hashlib
import json
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# --- encoding (crypto.md §1.1, §1.2) ---------------------------------------------------------------

TAG_ACCOUNT = b"pvault/v1/account-manifest\x00"
TAG_VAULT = b"pvault/v1/vault-manifest\x00"
TAG_RECORD = b"pvault/v1/item-record\x00"
FMT = 1
ZERO = bytes(32)


def u8(v):
    return struct.pack(">B", v)


def u16(v):
    return struct.pack(">H", v)


def u32(v):
    return struct.pack(">I", v)


def u64(v):
    return struct.pack(">Q", v)


def var(b):
    return u32(len(b)) + b


def sha256(b):
    return hashlib.sha256(b).digest()


def shake(label, n):
    return hashlib.shake_256(label.encode()).digest(n)


def ident(label):
    return sha256(label.encode())[:16]


# --- Ed25519 (RFC 8032 via `cryptography`) ---------------------------------------------------------


def seed_for(label):
    return sha256(("pvault-test user sign seed " + label).encode())


def pk_of(seed):
    return (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )


def sign(seed, msg):
    return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)


SEEDS = {e: seed_for("epoch %d" % e) for e in (1, 2, 3)}
ROGUE_SEED = seed_for("rogue")


def kem_pk(e):
    return shake("pvault-test x-wing public key epoch %d" % e, 1216)


def kdf_params(variant=0):
    # alg 0x01 Argon2id, m_kib, t, p = 1, salt (16)
    m, t = [(65536, 3), (131072, 4), (65536, 3)][variant]
    return u8(1) + u32(m) + u32(t) + u32(1) + shake("pvault-test salt %d" % variant, 16)


def bundle(which, e, gen, kdf=0):
    return shake("pvault-test bundle %s epoch %d gen %d kdf %d" % (which, e, gen, kdf), 105)


def grant(vault_id, vke, e):
    # A real grant is 1168 B (§3.3); the manifest only hashes it, so a short synthetic stand-in keeps
    # the vector files small without changing what is tested.
    return shake("pvault-test grant %s vke %d epoch %d" % (vault_id.hex(), vke, e), 48)


# --- record hash (crypto.md §5.1 over §4.1 fields) -------------------------------------------------


def record_bytes(r):
    return (
        TAG_RECORD
        + u8(FMT)
        + r["vault_id"]
        + r["item_id"]
        + u16(r["item_type"])
        + u64(r["revision"])
        + u32(r["vault_key_epoch"])
        + r["wrapped_item_key"]
        + var(r["overview"])
        + var(r["details"])
    )


def record_hash(r):
    return sha256(record_bytes(r))


def make_record(vault_id, item_id, revision, vke=1, item_type=1, label=""):
    tag = "%s/%s/%d/%s" % (vault_id.hex(), item_id.hex(), revision, label)
    return {
        "vault_id": vault_id,
        "item_id": item_id,
        "item_type": item_type,
        "revision": revision,
        "vault_key_epoch": vke,
        "wrapped_item_key": shake("wik " + tag, 72),
        "overview": shake("ov " + tag, 40),
        "details": shake("dt " + tag, 56),
    }


def record_json(r):
    return {
        "vault_id": r["vault_id"].hex(),
        "item_id": r["item_id"].hex(),
        "item_type": r["item_type"],
        "revision": r["revision"],
        "vault_key_epoch": r["vault_key_epoch"],
        "wrapped_item_key": r["wrapped_item_key"].hex(),
        "overview": r["overview"].hex(),
        "details": r["details"].hex(),
    }


# --- manifests (crypto.md §5.1) --------------------------------------------------------------------


def account_body(f):
    ab_seq, ab_hash = f.get("abandoned") or (0, ZERO)
    out = (
        TAG_ACCOUNT
        + u8(FMT)
        + u8(f["kind"])
        + f["account_id"]
        + u64(f["seq"])
        + f["prev_hash"]
        + u32(f["user_key_epoch"])
        + u32(f["recovery_gen"])
        + f["kdf_params"]
        + f["user_kem_pk"]
        + f["user_ed25519_pk"]
        + f["bundle_kek_hash"]
        + f["bundle_recovery_hash"]
        + f["writer_device_id"]
        + u64(f["created_at_ms"])
        + u64(ab_seq)
        + ab_hash
        + u32(len(f["vaults"]))
    )
    for v in f["vaults"]:
        cp_seq, cp_hash = v.get("checkpoint") or (0, ZERO)
        out += v["vault_id"] + u32(v["vault_key_epoch"]) + v["grant_hash"] + u64(cp_seq) + cp_hash
    return out


def vault_body(f):
    out = (
        TAG_VAULT
        + u8(FMT)
        + f["vault_id"]
        + u64(f["seq"])
        + f["prev_hash"]
        + u32(f["vault_key_epoch"])
        + u32(f["signer_epoch"])
        + f["writer_device_id"]
        + u64(f["created_at_ms"])
        + u32(len(f["items"]))
    )
    for it in f["items"]:
        out += it["item_id"] + u64(it["revision"]) + it["record_hash"]
    return out


def account_fields_json(f):
    return {
        "kind": f["kind"],
        "account_id": f["account_id"].hex(),
        "seq": f["seq"],
        "prev_hash": f["prev_hash"].hex(),
        "user_key_epoch": f["user_key_epoch"],
        "recovery_gen": f["recovery_gen"],
        "kdf_params": f["kdf_params"].hex(),
        "user_kem_pk": f["user_kem_pk"].hex(),
        "user_ed25519_pk": f["user_ed25519_pk"].hex(),
        "bundle_kek_hash": f["bundle_kek_hash"].hex(),
        "bundle_recovery_hash": f["bundle_recovery_hash"].hex(),
        "writer_device_id": f["writer_device_id"].hex(),
        "created_at_ms": f["created_at_ms"],
        "abandoned": None
        if not f.get("abandoned")
        else {"seq": f["abandoned"][0], "hash": f["abandoned"][1].hex()},
        "vaults": [
            {
                "vault_id": v["vault_id"].hex(),
                "vault_key_epoch": v["vault_key_epoch"],
                "grant_hash": v["grant_hash"].hex(),
                "checkpoint": None
                if not v.get("checkpoint")
                else {"seq": v["checkpoint"][0], "hash": v["checkpoint"][1].hex()},
            }
            for v in f["vaults"]
        ],
    }


def vault_fields_json(f):
    return {
        "vault_id": f["vault_id"].hex(),
        "seq": f["seq"],
        "prev_hash": f["prev_hash"].hex(),
        "vault_key_epoch": f["vault_key_epoch"],
        "signer_epoch": f["signer_epoch"],
        "writer_device_id": f["writer_device_id"].hex(),
        "created_at_ms": f["created_at_ms"],
        "items": [
            {
                "item_id": i["item_id"].hex(),
                "revision": i["revision"],
                "record_hash": i["record_hash"].hex(),
            }
            for i in f["items"]
        ],
    }


# --- a world: one account, its chains and items ----------------------------------------------------

ACCOUNT = ident("account A")
OTHER_ACCOUNT = ident("account B")
DEV_A = ident("device laptop")
DEV_B = ident("device phone")
V1 = bytes([0x21]) + ident("vault one")[1:]
V2 = bytes([0x42]) + ident("vault two")[1:]
V3 = bytes([0x63]) + ident("vault three")[1:]
assert V1 < V2 < V3
T0 = 1_780_000_000_000  # synthetic ms timestamp
DAY = 86_400_000
RETENTION = 180 * DAY  # crypto.md §5.6, api.md §5.2: vault chains kept 180 days back to a device's HWM
NOW = T0 + 30 * DAY  # the device clock of an ordinary sync step
LATER = NOW + RETENTION + DAY  # past the retention window since a sync at NOW


def item_id(n):
    return bytes([0x10 + n]) + ident("item %d" % n)[1:]


class World:
    """The server's honest history. `acct` and `vault[v]` are lists of manifest dicts
    {"fields", "bytes", "hash"}; index i holds seq i + 1."""

    def __init__(self, vaults=(V1,)):
        self.epoch = 1
        self.recovery_gen = 1
        self.kdf = 0
        self.clock = T0
        self.acct = []
        self.vault = {v: [] for v in vaults}
        self.items = {v: {} for v in vaults}  # item_id -> record
        self.vke = {v: 1 for v in vaults}
        self.cps = {v: None for v in vaults}
        self.transitions = {}  # epoch -> {vault: (seq, hash)}
        self.epoch_keys = {}

    def tick(self):
        self.clock += 60_000
        return self.clock

    # vault commits
    def vault_commit(self, v, puts=(), deletes=(), signer=None, seed=None, tamper=None):
        for n in deletes:
            del self.items[v][item_id(n)]
        for n in puts:
            iid = item_id(n)
            rev = self.items[v][iid]["revision"] + 1 if iid in self.items[v] else 1
            self.items[v][iid] = make_record(v, iid, rev, self.vke[v])
        chain = self.vault[v]
        signer = signer or self.epoch
        f = {
            "vault_id": v,
            "seq": len(chain) + 1,
            "prev_hash": chain[-1]["hash"] if chain else ZERO,
            "vault_key_epoch": self.vke[v],
            "signer_epoch": signer,
            "writer_device_id": DEV_A,
            "created_at_ms": self.tick(),
            "items": [
                {"item_id": iid, "revision": r["revision"], "record_hash": record_hash(r)}
                for iid, r in sorted(self.items[v].items())
            ],
        }
        if tamper:
            tamper(f)
        m = sign_vault(f, seed or SEEDS[signer])
        chain.append(m)
        return m

    def vault_entries(self, refresh=True, checkpoints=None):
        out = []
        for v in sorted(self.vault):
            if refresh and self.vault[v]:
                self.cps[v] = (len(self.vault[v]), self.vault[v][-1]["hash"])
            cp = self.cps[v] if checkpoints is None else checkpoints.get(v)
            out.append(
                {
                    "vault_id": v,
                    "vault_key_epoch": self.vke[v],
                    "grant_hash": sha256(grant(v, self.vke[v], self.epoch)),
                    "checkpoint": cp,
                }
            )
        return out

    def account_fields(self, kind=0, refresh=True, checkpoints=None):
        chain = self.acct
        return {
            "kind": kind,
            "account_id": ACCOUNT,
            "seq": len(chain) + 1,
            "prev_hash": chain[-1]["hash"] if chain else ZERO,
            "user_key_epoch": self.epoch,
            "recovery_gen": self.recovery_gen,
            "kdf_params": kdf_params(self.kdf),
            "user_kem_pk": kem_pk(self.epoch),
            "user_ed25519_pk": pk_of(SEEDS[self.epoch]),
            "bundle_kek_hash": sha256(self.bundle_kek()),
            "bundle_recovery_hash": sha256(self.bundle_recovery()),
            "writer_device_id": DEV_A,
            "created_at_ms": self.tick(),
            "abandoned": None,
            "vaults": self.vault_entries(refresh, checkpoints),
        }

    def account_commit(self, refresh=True, checkpoints=None, tamper=None, seed=None):
        f = self.account_fields(0, refresh, checkpoints)
        if tamper:
            tamper(f)
        m = sign_account(f, seed or SEEDS[self.epoch])
        self.acct.append(m)
        self.epoch_keys[self.epoch] = pk_of(SEEDS[self.epoch])
        return m

    def bundle_kek(self):
        return bundle("kek", self.epoch, self.recovery_gen, self.kdf)

    def bundle_recovery(self):
        return bundle("recovery", self.epoch, self.recovery_gen, self.kdf)

    def add_vault(self, v):
        self.vault[v] = []
        self.items[v] = {}
        self.vke[v] = 1
        self.cps[v] = None

    def rotate(self, new_sig_seed=None, prev_sig_seed=None, jump=1, drop_cp=None, tamper=None,
               prev_sig=True):
        """§5.4: one new-key vault manifest per vault, then a dual-signed kind 0x01."""
        old = self.epoch
        new = old + jump
        for v in sorted(self.vault):
            self.vault_commit(v, signer=new)
        self.epoch = new
        self.recovery_gen += 1
        f = self.account_fields(1, refresh=True)
        if drop_cp:
            for e in f["vaults"]:
                if e["vault_id"] == drop_cp:
                    e["checkpoint"] = None
        if tamper:
            tamper(f)
        body = account_body(f)
        sig = sign(new_sig_seed or SEEDS[new], body)
        sig_prev = sign(prev_sig_seed or SEEDS[old], body) if prev_sig else b""
        m = finish(f, body, sig + sig_prev)
        self.acct.append(m)
        self.epoch_keys[new] = pk_of(SEEDS[new])
        self.transitions[new] = {e["vault_id"]: e["checkpoint"] for e in f["vaults"]}
        return m

    def regenerate_kit(self):
        """§9 kit regeneration: a new RecoveryKey (recovery_gen + 1), new bundle_recovery, kind 0x00."""
        self.recovery_gen += 1
        return self.account_commit()

    def restore_manifest(self, abandoned, seed=None, tamper=None, drop_cp=None):
        """§5.5 step 2: kind 0x02 on the (restored) head, checkpoints = vault heads."""
        f = self.account_fields(2, refresh=True)
        f["abandoned"] = abandoned
        f["writer_device_id"] = DEV_B
        if drop_cp:
            for e in f["vaults"]:
                if e["vault_id"] == drop_cp:
                    e["checkpoint"] = None
        if tamper:
            tamper(f)
        m = sign_account(f, seed or SEEDS[self.epoch])
        self.acct.append(m)
        return m

    def head(self):
        return self.acct[-1]


def finish(fields, body, sigs):
    b = body + sigs
    return {"fields": fields, "body": body, "bytes": b, "hash": sha256(b), "sig": sigs}


def sign_account(f, seed):
    body = account_body(f)
    return finish(f, body, sign(seed, body))


def sign_vault(f, seed):
    body = vault_body(f)
    return finish(f, body, sign(seed, body))


def point(m):
    return {"seq": m["fields"]["seq"], "hash": m["hash"].hex()}


# --- serving a sync --------------------------------------------------------------------------------


def serve(w, acct_after=0, vault_after=None, vaults=None, **over):
    """Builds a sync step: the account chain after `acct_after`, each vault's chain after its HWM.
    The device clock is NOW unless `now_ms=` overrides it."""
    vault_after = vault_after or {}
    head = w.acct[-1]
    step = {
        "now_ms": NOW,
        "account_chain": [m["bytes"].hex() for m in w.acct[acct_after:]],
        "bundle_kek": w.bundle_kek().hex(),
        "bundle_recovery": w.bundle_recovery().hex(),
        "user_ed25519_pk": head["fields"]["user_ed25519_pk"].hex(),
        "kdf_params": head["fields"]["kdf_params"].hex(),
        "vaults": [],
    }
    if acct_after == len(w.acct):
        step["account_head"] = head["bytes"].hex()
    listed = [e["vault_id"] for e in head["fields"]["vaults"]]
    for v in vaults if vaults is not None else listed:
        chain = w.vault[v]
        after = vault_after.get(v, 0)
        entry = {
            "vault_id": v.hex(),
            "grant": grant(v, w.vke[v], w.epoch).hex(),
            "chain": [m["bytes"].hex() for m in chain[after:]],
            "records": [record_json(r) for _, r in sorted(w.items[v].items())],
        }
        if after == len(chain):
            entry["head"] = chain[-1]["bytes"].hex()
        step["vaults"].append(entry)
    step.update(over)
    return step


def pt(p):
    return None if p is None else {"seq": p[0], "hash": p[1].hex()}


def device_state(w, now=NOW):
    """The verifier state (crypto.md §5.1, §5.4, §5.5, D31) a device holds after it verified the whole
    honest history of `w` with its last sync at `now`, modelled from the spec:

    - account HWM = head; current_epoch, recovery_gen = the head's;
    - epoch_keys and transitions (the checkpoints each kind 0x01 recorded, by the epoch it moved into);
    - last_restore = the newest kind 0x02 manifest; a restore resets the vault checkpoints, so the
      newest checkpoint per vault is taken from the manifests from that restore on (all of them if
      there was none);
    - per vault listed in the head: HWM = vault head, signer_epoch = the head's, last_verified_ms =
      `now`."""
    head = w.acct[-1]
    listed = [e["vault_id"] for e in head["fields"]["vaults"]]
    start = max([i for i, m in enumerate(w.acct) if m["fields"]["kind"] == 2], default=0)
    newest = {}
    for m in w.acct[start:]:
        for e in m["fields"]["vaults"]:
            cp = e.get("checkpoint")
            if cp and (e["vault_id"] not in newest or cp[0] > newest[e["vault_id"]][0]):
                newest[e["vault_id"]] = cp
    restores = [m for m in w.acct if m["fields"]["kind"] == 2]
    return {
        "account": point(head),
        "current_epoch": w.epoch,
        "recovery_gen": head["fields"]["recovery_gen"],
        "epoch_keys": {str(e): k.hex() for e, k in sorted(w.epoch_keys.items())},
        "transitions": {
            str(e): {v.hex(): pt(cp) for v, cp in sorted(t.items()) if cp}
            for e, t in sorted(w.transitions.items())
        },
        "vaults": {
            v.hex(): {
                "hwm": point(w.vault[v][-1]),
                "signer_epoch": w.vault[v][-1]["fields"]["signer_epoch"],
                "checkpoint": pt(newest.get(v)),
                "last_verified_ms": now,
            }
            for v in listed
        },
        "last_restore": point(restores[-1]) if restores else None,
    }


def known(w, now=NOW):
    """Op "state": the state an honest full sync of `w` at `now` leaves (`device_state`). Used as the
    first step of negative vectors to keep the files small; the positive vectors reach the same
    states through real syncs."""
    return {"op": "state", **device_state(w, now)}


def vault_step(step, v):
    for e in step["vaults"]:
        if e["vault_id"] == v.hex():
            return e
    raise KeyError(v)


def expect_state(w, notice=None, events=(), now=NOW):
    out = device_state(w, now)
    out["restore_notice"] = notice
    out["events"] = list(events)
    return out


def scenario(name, steps, expected=None, error=None, comment=None):
    v = {
        "name": name,
        "inputs": {"op": "scenario", "account_id": ACCOUNT.hex(), "steps": steps},
        "expected": expected,
        "error": error,
    }
    if comment:
        v["comment"] = comment
    return v


def base_world(vaults=(V1, V2), commits=2):
    """Genesis with items, then a few ordinary commits."""
    w = World(vaults)
    for v in vaults:
        w.vault_commit(v, puts=[1, 2])
    w.account_commit()
    for i in range(commits):
        v = vaults[i % len(vaults)]
        w.vault_commit(v, puts=[3 + i])
        w.account_commit()
    return w


def reseal(m, seed, mutate=None, extra_sig=b""):
    """Re-encode a manifest after mutating its fields (Python-side encoder) and sign it."""
    f = copy.deepcopy(m["fields"])
    if mutate:
        mutate(f)
    body = account_body(f) if "kind" in f else vault_body(f)
    return finish(f, body, sign(seed, body) + extra_sig)


def flip(b, i=-1):
    b = bytearray(b)
    b[i] ^= 0x01
    return bytes(b)


# ===================================================================================================
# manifest.json
# ===================================================================================================


def construction_vectors():
    out = []
    # record_hash
    r1 = make_record(V1, item_id(1), 1, label="a")
    r2 = make_record(V1, item_id(2), 7, vke=3, item_type=4, label="b")
    r2["overview"] = b""
    r2["details"] = b""
    for name, r in (("record_hash_typical", r1), ("record_hash_empty_parts", r2)):
        out.append(
            {
                "name": name,
                "inputs": {"op": "record_hash", "record": record_json(r)},
                "expected": {"record_hash": record_hash(r).hex(), "preimage": record_bytes(r).hex()},
                "error": None,
            }
        )

    # account manifest kind 0x00, seq 1 and a later one with two vaults and checkpoints
    w = base_world()
    for name, m in (("account_manifest_genesis", w.acct[0]), ("account_manifest_seq3", w.acct[2])):
        f = m["fields"]
        out.append(
            {
                "name": name,
                "inputs": {
                    "op": "account_manifest",
                    "fields": account_fields_json(f),
                    "seed": SEEDS[1].hex(),
                    "bundle_kek": bundle("kek", 1, 1).hex(),
                    "bundle_recovery": bundle("recovery", 1, 1).hex(),
                },
                "expected": {
                    "body": m["body"].hex(),
                    "manifest": m["bytes"].hex(),
                    "hash": m["hash"].hex(),
                },
                "error": None,
            }
        )
    # vault manifests: seq 1 with items, a later one
    for name, m in (("vault_manifest_seq1", w.vault[V1][0]), ("vault_manifest_seq2", w.vault[V1][1])):
        out.append(
            {
                "name": name,
                "inputs": {
                    "op": "vault_manifest",
                    "fields": vault_fields_json(m["fields"]),
                    "seed": SEEDS[1].hex(),
                },
                "expected": {
                    "body": m["body"].hex(),
                    "manifest": m["bytes"].hex(),
                    "hash": m["hash"].hex(),
                },
                "error": None,
            }
        )
    # an empty vault manifest
    fe = {
        "vault_id": V3,
        "seq": 1,
        "prev_hash": ZERO,
        "vault_key_epoch": 1,
        "signer_epoch": 1,
        "writer_device_id": DEV_B,
        "created_at_ms": T0,
        "items": [],
    }
    me = sign_vault(fe, SEEDS[1])
    out.append(
        {
            "name": "vault_manifest_empty",
            "inputs": {"op": "vault_manifest", "fields": vault_fields_json(fe), "seed": SEEDS[1].hex()},
            "expected": {"body": me["body"].hex(), "manifest": me["bytes"].hex(), "hash": me["hash"].hex()},
            "error": None,
        }
    )

    # signing refusals
    f = account_fields_json(w.acct[2]["fields"])

    def acct_neg(name, fields, error, seed=SEEDS[1], kek=None, rec=None, comment=None):
        v = {
            "name": name,
            "inputs": {
                "op": "account_manifest",
                "fields": fields,
                "seed": seed.hex(),
                "bundle_kek": (kek or bundle("kek", 1, 1)).hex(),
                "bundle_recovery": (rec or bundle("recovery", 1, 1)).hex(),
            },
            "expected": None,
            "error": error,
        }
        if comment:
            v["comment"] = comment
        out.append(v)

    g = copy.deepcopy(f)
    g["vaults"].reverse()
    acct_neg("sign_refuses_unsorted_vault_list", g, "unsorted")
    g = copy.deepcopy(f)
    g["vaults"][1]["vault_id"] = g["vaults"][0]["vault_id"]
    acct_neg("sign_refuses_duplicate_vault", g, "duplicate")
    acct_neg("sign_refuses_bundle_kek_mismatch", f, "bundle_hash_mismatch",
             kek=bundle("kek", 1, 2), comment="§5.1 write rule: never sign a bundle_*_hash that differs from the blobs")
    acct_neg("sign_refuses_bundle_recovery_mismatch", f, "bundle_hash_mismatch", rec=bundle("recovery", 9, 9))
    acct_neg("sign_refuses_seed_of_other_key", f, "key_mismatch", seed=ROGUE_SEED)
    g = copy.deepcopy(f)
    g["abandoned"] = {"seq": 9, "hash": "aa" * 32}
    acct_neg("sign_refuses_abandoned_on_normal", g, "malformed")
    g = copy.deepcopy(f)
    g["kind"] = 2
    acct_neg("sign_refuses_restore_without_abandoned", g, "malformed")
    g = copy.deepcopy(f)
    g["kind"] = 1
    acct_neg("sign_refuses_transition_via_single_signer", g, "wrong_kind")
    g = copy.deepcopy(f)
    g["recovery_gen"] = 0
    acct_neg("sign_refuses_recovery_gen_zero", g, "malformed", comment="§3.3: recovery_gen starts at 1")
    g = copy.deepcopy(f)
    g["vaults"][0]["vault_key_epoch"] = 0
    acct_neg("sign_refuses_vault_key_epoch_zero", g, "malformed", comment="§3.3: writers must not use 0")

    vf = vault_fields_json(w.vault[V1][1]["fields"])
    g = copy.deepcopy(vf)
    g["items"].reverse()
    out.append({"name": "sign_refuses_unsorted_item_list",
                "inputs": {"op": "vault_manifest", "fields": g, "seed": SEEDS[1].hex()},
                "expected": None, "error": "unsorted"})
    g = copy.deepcopy(vf)
    g["items"][1]["item_id"] = g["items"][0]["item_id"]
    out.append({"name": "sign_refuses_duplicate_item",
                "inputs": {"op": "vault_manifest", "fields": g, "seed": SEEDS[1].hex()},
                "expected": None, "error": "duplicate"})
    g = copy.deepcopy(vf)
    g["vault_key_epoch"] = 0
    out.append({"name": "vault_sign_refuses_vault_key_epoch_zero",
                "inputs": {"op": "vault_manifest", "fields": g, "seed": SEEDS[1].hex()},
                "expected": None, "error": "malformed"})
    return out


def manifest_scenarios():
    out = []
    w = base_world()  # account seq 1..3, V1: 2 manifests, V2: 2 manifests

    # --- positive ---
    out.append(scenario("fresh_device_full_sync", [serve(w)], expect_state(w)))

    w2 = copy.deepcopy(w)
    w2.vault_commit(V1, puts=[1], deletes=[2])  # edit + purge
    w2.account_commit()
    w2.vault_commit(V2, puts=[9])
    w2.account_commit(refresh=False)  # a normal write that doesn't refresh checkpoints
    s1 = serve(w)
    s2 = serve(w2, acct_after=3, vault_after={V1: 2, V2: 2})
    s3 = serve(w2, acct_after=5, vault_after={V1: 3, V2: 3})
    out.append(scenario("incremental_then_unchanged", [s1, s2, s3], expect_state(w2),
                        comment="second sync gets only the new manifests; third has nothing new"))

    # vault-only commit (account chain unchanged)
    w3 = copy.deepcopy(w)
    w3.vault_commit(V1, puts=[7])
    out.append(scenario("vault_only_commit", [serve(w), serve(w3, acct_after=3, vault_after={V1: 2, V2: 2})],
                        expect_state(w3)))

    # §5.6: pruned vault chain, fresh device re-anchors on the newest checkpoint
    wp = copy.deepcopy(w)
    wp.vault_commit(V1, puts=[11])
    wp.vault_commit(V1, puts=[12])
    wp.account_commit()  # checkpoint V1 = seq 4
    wp.vault_commit(V1, puts=[13])  # V1 seq 5, beyond the checkpoint
    s = serve(wp, vault_after={V1: 4})  # server 410'd below 4; client refetched after=4
    out.append(scenario("fresh_device_reanchors_pruned_vault", [s], expect_state(wp),
                        comment="crypto.md §5.6: automatic re-anchor through the account-chain checkpoint"))
    out[-1]["expected"]["events"] = ["reanchor:%s:0:4" % V1.hex()]
    wq = copy.deepcopy(wp)
    wq.vault[V1].pop()  # head is exactly the checkpoint
    wq.items[V1].pop(item_id(13))
    s = serve(wq, vault_after={V1: 4})
    out.append(scenario("fresh_device_vault_head_is_checkpoint", [s], expect_state(wq)))
    out[-1]["expected"]["events"] = ["reanchor:%s:0:4" % V1.hex()]

    # reanchor_point op: only past the retention window since this device last verified the vault
    out.append(scenario("reanchor_point_after_410", [serve(w), {"op": "reanchor_point", "vault_id": V1.hex(),
                                                                "now_ms": LATER, "expect_after": 2}],
                        expect_state(w),
                        comment="last verified sync of V1 more than 180 days ago: an honest server may have pruned"))
    out.append(scenario("reanchor_point_410_within_retention",
                        [serve(w), {"op": "reanchor_point", "vault_id": V1.hex(), "now_ms": NOW + DAY}],
                        error="chain_unavailable",
                        comment="security fix (§5.6): an honest server keeps the chain for 180 days back to this "
                                "device's HWM, so a 410 inside the window fails closed"))

    # manual re-anchor (§5.6): device with an old vault HWM, no checkpoint above it
    wm = copy.deepcopy(w)
    wm.vault_commit(V1, puts=[20])
    wm.vault_commit(V1, puts=[21])
    kek = shake("pvault-test session kek", 32).hex()
    manual = {"op": "manual_reanchor", "vault_id": V1.hex(), "head": wm.vault[V1][-1]["bytes"].hex(),
              "session_kek": kek, "rederived_kek": kek, "now_ms": NOW + DAY}
    exp = expect_state(w)
    exp["vaults"][V1.hex()].update(hwm=point(wm.vault[V1][-1]), signer_epoch=1, last_verified_ms=NOW + DAY)
    exp["events"] = ["manual_reanchor:%s:2:4" % V1.hex()]
    out.append(scenario("manual_vault_reanchor", [serve(w), manual], exp))
    bad = dict(manual, rederived_kek=shake("pvault-test wrong kek", 32).hex())
    out.append(scenario("manual_reanchor_wrong_mp", [known(w), bad], error="reanchor_refused"))
    older = dict(manual, head=w.vault[V1][0]["bytes"].hex())
    out.append(scenario("manual_reanchor_head_older_than_hwm", [known(w), older], error="reanchor_refused"))
    out.append(scenario("reanchor_point_without_checkpoint",
                        [known(wm), {"op": "reanchor_point", "vault_id": V1.hex(), "now_ms": LATER}],
                        error="chain_unavailable",
                        comment="vault HWM 4, newest checkpoint 2: fail closed, only the manual path is left"))

    # --- §5.6 security fix: a vault fork hidden behind another device's checkpoint ---
    # Device A synced w (V1 HWM 2) and then wrote X3 itself. The server forks V1 at 2: device B sees
    # Y3, Y4 and makes an ordinary account write whose checkpoint names Y4. Served to A from its HWM,
    # Y4 is a fork; served at the checkpoint (a 410 for after=3, or head = checkpoint), A would have
    # re-anchored onto B's branch and lost X3 silently. Inside the retention window it fails closed.
    wa = copy.deepcopy(w)
    wa.vault_commit(V1, puts=[1])  # X3: A's own edit of item 1 (revision 2)
    wy = copy.deepcopy(w)
    wy.vault_commit(V1, puts=[3])  # Y3
    wy.vault_commit(V1, puts=[4])  # Y4
    wy.account_commit()  # seq 4, checkpoint V1 = Y4
    a_sync = serve(wa)  # A: account 3, V1 HWM X3, V2 HWM 2
    fork_head = serve(wy, acct_after=3, vault_after={V1: 4, V2: 2}, now_ms=NOW + DAY)
    out.append(scenario("vault_fork_hidden_by_checkpoint_head", [a_sync, fork_head], error="chain_unavailable",
                        comment="security fix (§5.6): head = the checkpoint on the other branch, no chain; "
                                "A verified V1 a day ago, so no automatic re-anchor"))
    wy5 = copy.deepcopy(wy)
    wy5.vault_commit(V1, puts=[5])  # Y5, beyond the checkpoint
    fork_chain = serve(wy5, acct_after=3, vault_after={V1: 4, V2: 2}, now_ms=NOW + DAY)
    out.append(scenario("vault_fork_hidden_by_checkpoint_chain", [a_sync, fork_chain], error="chain_unavailable",
                        comment="same, the server serves the chain from the checkpoint (as after a 410)"))
    from_hwm = serve(wy, acct_after=3, vault_after={V1: 3, V2: 2}, now_ms=NOW + DAY)
    out.append(scenario("vault_fork_served_from_hwm", [a_sync, from_hwm], error="fork",
                        comment="the honest-looking path from A's HWM shows the fork: Y4 doesn't extend X3"))
    st = known(wa)
    st["vaults"][V1.hex()]["last_verified_ms"] = None
    out.append(scenario("vault_reanchor_last_verified_unknown", [st, fork_head], error="chain_unavailable",
                        comment="a HWM without a last-verified time (state migrated from version 1) fails closed"))
    st = known(wa, now=NOW + 2 * DAY)
    out.append(scenario("vault_reanchor_clock_moved_back", [st, fork_head], error="chain_unavailable",
                        comment="last verified after now (device clock moved back): fails closed"))
    # Past the window the re-anchor is allowed (the server may have pruned), with a fork warning: the
    # residual is a server that withholds a vault from this device for more than 180 days.
    late = serve(wy5, acct_after=3, vault_after={V1: 4, V2: 2}, now_ms=LATER)
    exp = expect_state(wy5, now=LATER, events=["reanchor:%s:3:4" % V1.hex(), "fork_suspect:%s:3:4" % V1.hex()])
    out.append(scenario("vault_reanchor_after_retention_warns_fork", [a_sync, late], exp,
                        comment="last verified sync more than 180 days ago: automatic re-anchor allowed, with the "
                                "fork-suspect warning the UI must show"))
    # Honest pruning after a long absence: same mechanics, same warning.
    wl = copy.deepcopy(w)
    wl.vault_commit(V1, puts=[14])
    wl.vault_commit(V1, puts=[15])
    wl.account_commit()  # checkpoint V1 = 4
    wl.vault_commit(V1, puts=[16])  # V1 5
    s = serve(wl, acct_after=3, vault_after={V1: 4, V2: 2}, now_ms=LATER)
    exp = expect_state(wl, now=LATER, events=["reanchor:%s:2:4" % V1.hex(), "fork_suspect:%s:2:4" % V1.hex()])
    out.append(scenario("returning_device_reanchors_pruned_vault", [serve(w), s], exp,
                        comment="§5.6: a device back after more than 180 days re-anchors through the checkpoint"))

    # --- §3.3: recovery_gen and vault_key_epoch start at 1; recovery_gen never decreases ---
    wk = copy.deepcopy(w)
    wk.regenerate_kit()  # seq 4, recovery_gen 2
    out.append(scenario("kit_regeneration_raises_recovery_gen", [serve(w), serve(wk, acct_after=3, vault_after={V1: 2, V2: 2})],
                        expect_state(wk)))
    wd = copy.deepcopy(wk)
    wd.recovery_gen = 1
    wd.account_commit()  # seq 5 back at recovery_gen 1, validly signed
    out.append(scenario("recovery_gen_decreased", [known(wk), serve(wd, acct_after=4, vault_after={V1: 2, V2: 2})],
                        error="recovery_gen_decreased",
                        comment="§3.3: recovery_gen only grows (an old kit must not become current again)"))
    out.append(scenario("recovery_gen_decreased_fresh_device", [serve(wd)], error="recovery_gen_decreased"))
    s = serve(w)
    s["account_chain"][2] = reseal(w.acct[2], SEEDS[1], lambda f: f.update(recovery_gen=0))["bytes"].hex()
    out.append(scenario("served_account_recovery_gen_zero", [s], error="malformed",
                        comment="§3.3: every manifest refuses recovery_gen 0"))
    s = serve(w)
    s["account_chain"][2] = reseal(w.acct[2], SEEDS[1],
                                   lambda f: f["vaults"][0].update(vault_key_epoch=0))["bytes"].hex()
    out.append(scenario("served_account_vault_key_epoch_zero", [s], error="malformed"))
    s = serve(w)
    vault_step(s, V1)["chain"][1] = reseal(w.vault[V1][1], SEEDS[1],
                                           lambda f: f.update(vault_key_epoch=0))["bytes"].hex()
    out.append(scenario("served_vault_manifest_vault_key_epoch_zero", [s], error="malformed"))

    # --- negatives (crypto.md §13 manifest.json list) ---
    s = serve(w)
    s["account_chain"][1] = flip(bytes.fromhex(s["account_chain"][1])).hex()
    out.append(scenario("account_bad_signature", [s], error="bad_signature"))
    s = serve(w)
    vs = vault_step(s, V2)
    vs["chain"][0] = flip(bytes.fromhex(vs["chain"][0]), -10).hex()
    out.append(scenario("vault_bad_signature", [s], error="bad_signature"))
    # kdf params changed after signing ("serve weak KdfParams")
    m = w.acct[2]
    body = bytearray(m["bytes"])
    off = len(TAG_ACCOUNT) + 2 + 16 + 8 + 32 + 4 + 4 + 1  # m_kib
    body[off:off + 4] = u32(8)
    s = serve(w)
    s["account_chain"][2] = bytes(body).hex()
    out.append(scenario("account_weakened_kdf_params", [s], error="bad_signature"))

    # seq below HWM: served head older than the HWM
    out.append(scenario("account_seq_below_hwm", [known(w), serve(w, acct_after=3, account_head=w.acct[1]["bytes"].hex())],
                        error="rollback"))
    s = serve(w, acct_after=3, account_chain=[w.acct[2]["bytes"].hex()])
    out.append(scenario("account_chain_starts_at_or_below_hwm", [known(w), s], error="rollback"))
    # same seq, other hash
    wf = copy.deepcopy(w)
    wf.acct.pop()
    wf.account_commit()  # validly signed seq 3', other created_at
    out.append(scenario("account_same_seq_other_hash", [known(w), serve(wf, acct_after=3)], error="fork"))
    # forked branch with a higher seq
    wf.account_commit()
    wf.account_commit()  # 3', 4', 5'
    out.append(scenario("account_fork_higher_seq", [known(w), serve(wf, acct_after=3)], error="fork",
                        comment="4' has seq HWM+1 but prev_hash = hash(3') != HWM hash"))
    # gap
    wg = copy.deepcopy(w)
    wg.account_commit()
    wg.account_commit()  # 4, 5
    s = serve(wg, acct_after=4)  # serves only 5 to a device at 3
    out.append(scenario("account_gap_after_hwm", [known(w), s], error="chain_gap"))
    s2 = serve(wg)
    del s2["account_chain"][3]  # 1,2,3,5
    out.append(scenario("account_gap_inside_chain", [s2], error="chain_gap"))
    out.append(scenario("fresh_device_chain_not_from_seq1", [serve(w, acct_after=1)], error="chain_gap"))
    s = serve(wg, acct_after=3)
    s["account_head"] = wg.acct[3]["bytes"].hex()  # chain ends at 5, head says 4
    out.append(scenario("account_head_mismatch", [known(w), s], error="head_mismatch"))
    s = serve(w, acct_after=3)
    s["account_head"] = wg.acct[4]["bytes"].hex()  # head newer but no chain
    out.append(scenario("account_head_without_chain", [known(w), s], error="chain_gap"))
    # other account
    s = serve(w)
    s["account_chain"][1] = reseal(w.acct[1], SEEDS[1], lambda f: f.update(account_id=OTHER_ACCOUNT))["bytes"].hex()
    out.append(scenario("account_manifest_of_other_account", [s], error="wrong_chain"))

    # vault rollback / fork / gap
    wv = copy.deepcopy(w)
    wv.vault_commit(V1, puts=[30])
    wv.vault_commit(V1, puts=[31])  # V1 seq 4, no account write: checkpoint stays 2
    s1 = serve(wv)
    s2 = serve(w, acct_after=3, vault_after={V1: 4, V2: 2})
    vault_step(s2, V1)["head"] = w.vault[V1][-1]["bytes"].hex()
    out.append(scenario("vault_seq_below_hwm", [s1, s2], error="rollback"))
    wvf = copy.deepcopy(wv)
    wvf.vault[V1].pop()
    wvf.items[V1].pop(item_id(31))
    wvf.vault_commit(V1, puts=[32])  # 4'
    s2 = serve(wvf, acct_after=3, vault_after={V1: 4, V2: 2})
    out.append(scenario("vault_same_seq_other_hash", [s1, s2], error="fork"))
    # a real vault fork: branch from 2
    wb = copy.deepcopy(w)  # V1 seq 2
    wb.vault_commit(V1, puts=[40])  # 3
    wb2 = copy.deepcopy(w)
    wb2.vault_commit(V1, puts=[41])  # 3'
    wb2.vault_commit(V1, puts=[42])  # 4'
    s1 = serve(wb)
    s2 = serve(wb2, acct_after=3, vault_after={V1: 3, V2: 2})
    out.append(scenario("vault_fork_higher_seq", [s1, s2], error="fork",
                        comment="device V1 HWM 3; served 4' whose prev_hash is hash(3')"))
    wgap = copy.deepcopy(wb)
    wgap.vault_commit(V1, puts=[43])
    wgap.vault_commit(V1, puts=[44])  # 4, 5
    s2 = serve(wgap, acct_after=3, vault_after={V1: 4, V2: 2})  # serves only 5
    out.append(scenario("vault_gap_no_checkpoint", [s1, s2], error="chain_gap"))
    s2 = serve(wgap, acct_after=3, vault_after={V1: 3, V2: 2})
    vault_step(s2, V1)["head"] = wgap.vault[V1][3]["bytes"].hex()
    out.append(scenario("vault_head_mismatch", [s1, s2], error="head_mismatch"))
    s = serve(w)
    vault_step(s, V1)["chain"][1] = reseal(w.vault[V1][1], SEEDS[1], lambda f: f.update(vault_id=V2))["bytes"].hex()
    out.append(scenario("vault_manifest_of_other_vault", [s], error="wrong_chain"))

    # checkpoints
    wc = copy.deepcopy(w)
    wc.vault_commit(V1, puts=[50])  # V1 seq 3
    forked = copy.deepcopy(wc)
    forked.vault[V1].pop()
    forked.items[V1].pop(item_id(50))
    alt = forked.vault_commit(V1, puts=[51])  # 3'
    wc.account_commit(checkpoints={V1: (3, alt["hash"]), V2: wc.cps[V2]}, refresh=False)
    s = serve(wc)
    out.append(scenario("vault_chain_disagrees_with_checkpoint", [s], error="checkpoint_mismatch",
                        comment="account checkpoint names 3' but the vault chain passes 3"))
    wc2 = copy.deepcopy(w)
    wc2.vault_commit(V1, puts=[52])
    wc2.account_commit()  # checkpoint V1 = 3
    s = serve(wc2)
    v1 = vault_step(s, V1)
    v1["chain"] = v1["chain"][:2]
    v1["records"] = [record_json(r) for _, r in sorted(w.items[V1].items())]
    out.append(scenario("vault_head_older_than_checkpoint", [s], error="rollback",
                        comment="whole-vault rollback below a signed checkpoint, even on a fresh device"))
    wc3 = copy.deepcopy(w)
    wc3.account_commit(checkpoints={V1: (2, sha256(b"other")), V2: wc3.cps[V2]}, refresh=False)
    out.append(scenario("checkpoint_conflicts_with_vault_hwm", [known(w), serve(wc3, acct_after=3, vault_after={V1: 2, V2: 2})],
                        error="checkpoint_mismatch"))

    # items
    def item_case(name, mutate, error, comment=None):
        s = serve(w)
        recs = vault_step(s, V1)["records"]
        mutate(recs)
        out.append(scenario(name, [s], error=error, comment=comment))

    item_case("missing_listed_item", lambda r: r.pop(0), "item_missing")
    extra = record_json(make_record(V1, item_id(60), 1))
    item_case("unlisted_item", lambda r: r.append(extra), "item_unlisted")
    wr = copy.deepcopy(w)
    old_rec = record_json(w.items[V1][item_id(1)])
    wr.vault_commit(V1, puts=[1])  # item 1 at revision 2
    s1 = serve(w)
    s2 = serve(wr, acct_after=3, vault_after={V1: 2, V2: 2})
    recs = vault_step(s2, V1)["records"]
    recs[0] = old_rec
    out.append(scenario("older_item_revision", [s1, s2], error="item_revision_mismatch"))

    def tamper_overview(r):
        r[0]["overview"] = flip(bytes.fromhex(r[0]["overview"])).hex()

    item_case("item_record_tampered", tamper_overview, "item_hash_mismatch")

    def swap(r):
        a, b = r[0], r[1]
        a["item_id"], b["item_id"] = b["item_id"], a["item_id"]
        r[0], r[1] = b, a

    item_case("items_swapped", swap, "item_hash_mismatch",
              comment="each record served under the other item's id")

    def other_vault(r):
        r[0] = record_json(w.items[V2][item_id(1)])

    item_case("item_from_other_vault", other_vault, "item_vault_mismatch")
    item_case("item_served_twice", lambda r: r.append(copy.deepcopy(r[0])), "duplicate_item")

    # unsorted / duplicate lists in served (validly signed) manifests
    def resealed_head(mutate):
        s = serve(w)
        m = reseal(w.acct[2], SEEDS[1], mutate)
        s["account_chain"][2] = m["bytes"].hex()
        return s

    out.append(scenario("served_account_vault_list_unsorted",
                        [resealed_head(lambda f: f["vaults"].reverse())], error="unsorted"))
    out.append(scenario("served_account_vault_list_duplicate",
                        [resealed_head(lambda f: f["vaults"].__setitem__(1, copy.deepcopy(f["vaults"][0])))],
                        error="duplicate"))

    def resealed_vault(mutate):
        s = serve(w)
        m = reseal(w.vault[V1][1], SEEDS[1], mutate)
        vault_step(s, V1)["chain"][1] = m["bytes"].hex()
        return s

    out.append(scenario("served_vault_item_list_unsorted", [resealed_vault(lambda f: f["items"].reverse())],
                        error="unsorted"))
    out.append(scenario("served_vault_item_list_duplicate",
                        [resealed_vault(lambda f: f["items"].__setitem__(1, copy.deepcopy(f["items"][0])))],
                        error="duplicate"))

    # bundle hashes, keys, kdf
    out.append(scenario("bundle_kek_hash_mismatch", [serve(w, bundle_kek=bundle("kek", 1, 1, 1).hex())],
                        error="bundle_hash_mismatch"))
    out.append(scenario("bundle_recovery_hash_mismatch",
                        [serve(w, bundle_recovery=shake("garbage", 105).hex())], error="bundle_hash_mismatch"))
    out.append(scenario("head_ed25519_pk_differs_from_bundle", [serve(w, user_ed25519_pk=pk_of(ROGUE_SEED).hex())],
                        error="head_key_mismatch"))
    out.append(scenario("head_kem_pk_differs_from_bundle", [serve(w, user_kem_pk=kem_pk(9).hex())],
                        error="head_key_mismatch"))
    out.append(scenario("head_kdf_params_differ_from_login", [serve(w, kdf_params=kdf_params(1).hex())],
                        error="kdf_mismatch"))
    # key swap without a transition (signed by the current key, lists another key)
    wk = copy.deepcopy(w)
    wk.account_commit(tamper=lambda f: f.update(user_ed25519_pk=pk_of(ROGUE_SEED)))
    out.append(scenario("key_swap_without_transition", [known(w), serve(wk, acct_after=3, user_ed25519_pk=pk_of(ROGUE_SEED).hex())],
                        error="key_mismatch"))

    # vaults and grants
    s = serve(w)
    vault_step(s, V1)["grant"] = grant(V1, 1, 9).hex()
    out.append(scenario("server_chosen_grant", [s], error="grant_hash_mismatch",
                        comment="§3.3: a VaultKey wrapped by the server to the user's public key"))
    winj = copy.deepcopy(w)
    winj.add_vault(V3)
    winj.vault_commit(V3, puts=[1])
    s = serve(winj, vaults=[V1, V2, V3])
    out.append(scenario("injected_vault", [s], error="vault_unlisted"))
    out.append(scenario("listed_vault_missing", [serve(w, vaults=[V1])], error="vault_missing"))
    return out


# ===================================================================================================
# manifest-epoch.json
# ===================================================================================================


def epoch_vectors():
    out = []
    w = base_world()
    pre = copy.deepcopy(w)
    w.rotate()  # account seq 4 kind 0x01; V1, V2 get a new-key manifest (seq 3)
    t = w.acct[-1]
    out.append(
        {
            "name": "key_transition_encoding",
            "inputs": {
                "op": "key_transition",
                "fields": account_fields_json(t["fields"]),
                "new_seed": SEEDS[2].hex(),
                "prev_seed": SEEDS[1].hex(),
                "bundle_kek": w.bundle_kek().hex(),
                "bundle_recovery": w.bundle_recovery().hex(),
            },
            "expected": {
                "body": t["body"].hex(),
                "sig": t["sig"][:64].hex(),
                "sig_prev": t["sig"][64:].hex(),
                "manifest": t["bytes"].hex(),
                "hash": t["hash"].hex(),
            },
            "error": None,
        }
    )
    out.append({
        "name": "key_transition_refuses_reused_key",
        "inputs": {"op": "key_transition", "fields": account_fields_json(t["fields"]),
                   "new_seed": SEEDS[2].hex(), "prev_seed": SEEDS[2].hex(),
                   "bundle_kek": w.bundle_kek().hex(), "bundle_recovery": w.bundle_recovery().hex()},
        "expected": None, "error": "key_mismatch"})
    g = account_fields_json(t["fields"])
    g["vaults"][0]["checkpoint"] = None
    out.append({
        "name": "key_transition_refuses_missing_checkpoint",
        "inputs": {"op": "key_transition", "fields": g, "new_seed": SEEDS[2].hex(), "prev_seed": SEEDS[1].hex(),
                   "bundle_kek": w.bundle_kek().hex(), "bundle_recovery": w.bundle_recovery().hex()},
        "expected": None, "error": "missing_checkpoint"})

    w.vault_commit(V1, puts=[5])
    w.account_commit()
    ev = ["key_transition:4:2"]
    out.append(scenario("fresh_device_across_transition", [serve(w)], expect_state(w, events=ev),
                        comment="old-epoch vault manifests below the transition checkpoint are accepted"))
    out.append(scenario("incremental_across_transition",
                        [serve(pre), serve(w, acct_after=3, vault_after={V1: 2, V2: 2})],
                        expect_state(w, events=ev)))
    w3 = copy.deepcopy(w)
    w3.rotate()
    w3.vault_commit(V2, puts=[6])
    w3.account_commit()
    out.append(scenario("two_transitions", [serve(w3)],
                        expect_state(w3, events=["key_transition:4:2", "key_transition:6:3"])))

    def transition_case(name, error, comment=None, **kw):
        wt = copy.deepcopy(pre)
        wt.rotate(**kw)
        out.append(scenario(name, [known(pre), serve(wt, acct_after=3, vault_after={V1: 2, V2: 2})],
                            error=error, comment=comment))

    transition_case("transition_signed_by_new_key_only", "bad_prev_signature", prev_sig_seed=SEEDS[2],
                    comment="sig_prev made with the new key instead of the epoch-1 key")
    transition_case("transition_without_sig_prev", "malformed", prev_sig=False,
                    comment="kind 0x01 with a single signature: sig_prev absent")
    transition_case("transition_signed_by_old_key_only", "bad_signature", new_sig_seed=SEEDS[1])
    transition_case("epoch_jump_of_2", "epoch_jump", jump=2)
    transition_case("transition_missing_checkpoint", "missing_checkpoint", drop_cp=V2)
    transition_case("transition_reuses_old_key", "key_mismatch", new_sig_seed=SEEDS[1],
                    tamper=lambda f: f.update(user_ed25519_pk=pk_of(SEEDS[1])))
    transition_case("transition_without_new_recovery_gen", "recovery_gen_not_bumped",
                    tamper=lambda f: f.update(recovery_gen=f["recovery_gen"] - 1),
                    comment="§5.4, §9: a rotation makes a new RecoveryKey, recovery_gen + 1 (CR-3)")
    transition_case("transition_recovery_gen_skips", "recovery_gen_not_bumped",
                    tamper=lambda f: f.update(recovery_gen=f["recovery_gen"] + 1))

    # kind 0x00 by the old key after the transition
    wo = copy.deepcopy(w)
    wo.epoch = 1
    wo.account_commit()  # epoch 1 body, old key
    wo.epoch = 2
    out.append(scenario("normal_by_old_key_after_transition",
                        [serve(w), serve(wo, acct_after=5, vault_after={V1: 4, V2: 3})], error="stale_epoch"))
    wo = copy.deepcopy(w)
    wo.account_commit(seed=SEEDS[1])  # claims epoch 2, signed by the epoch-1 key
    out.append(scenario("normal_claims_new_epoch_signed_by_old_key",
                        [serve(w), serve(wo, acct_after=5, vault_after={V1: 4, V2: 3})], error="bad_signature"))
    wo = copy.deepcopy(pre)
    wo.epoch = 2
    wo.epoch_keys[2] = pk_of(SEEDS[2])
    wo.account_commit()  # epoch 2 without a transition
    out.append(scenario("epoch_change_without_transition",
                        [serve(pre), serve(wo, acct_after=3, vault_after={V1: 2, V2: 2})], error="epoch_mismatch"))

    # vault manifests across the transition. Device synced before the rotation: V1 HWM 2 (epoch 1).
    # The rotation made V1 seq 3 (new key) and recorded checkpoint V1 = 3.
    ws = copy.deepcopy(w)  # honest after-rotation world
    stale = copy.deepcopy(pre)
    stale.vault_commit(V1, puts=[70])  # 3' signed by the epoch-1 key
    s2 = serve(ws, acct_after=3, vault_after={V1: 2, V2: 2})
    v1 = vault_step(s2, V1)
    v1["chain"] = [stale.vault[V1][2]["bytes"].hex()]
    v1["records"] = [record_json(r) for _, r in sorted(stale.items[V1].items())]
    out.append(scenario("vault_old_key_at_transition_checkpoint", [known(pre), s2], error="stale_epoch",
                        comment="§5.1 rule 2: an old-key manifest only strictly below the transition checkpoint"))
    wr = copy.deepcopy(pre)
    wr.rotate()  # account 4 (kind 0x01, checkpoint V1 = 3), nothing after it
    wr.vault_commit(V1, puts=[71], signer=1)  # V1 seq 4 signed by the epoch-1 key
    out.append(scenario("vault_old_key_beyond_checkpoint", [serve(wr, vault_after={V1: 3})], error="stale_epoch",
                        comment="fresh device re-anchors V1 on the transition checkpoint (3); seq 4 by the old key"))
    # same, from a device that already crossed: V1 HWM 4 (epoch 2) then an old-key manifest at 5
    wx = copy.deepcopy(w)
    wx.vault_commit(V1, puts=[72], signer=1)
    out.append(scenario("vault_epoch_decreased", [known(w), serve(wx, acct_after=5, vault_after={V1: 4, V2: 3})],
                        error="epoch_decreased"))
    wu = copy.deepcopy(w)
    wu.vault_commit(V1, puts=[73], signer=3, seed=SEEDS[3])
    out.append(scenario("vault_unknown_epoch", [known(w), serve(wu, acct_after=5, vault_after={V1: 4, V2: 3})],
                        error="unknown_epoch"))
    # vault head stops before the transition checkpoint (old epoch, below it, but rollback)
    s2 = serve(ws, acct_after=3, vault_after={V1: 2, V2: 2})
    v1 = vault_step(s2, V1)
    v1["chain"] = []
    v1["head"] = pre.vault[V1][1]["bytes"].hex()
    v1["records"] = [record_json(r) for _, r in sorted(pre.items[V1].items())]
    out.append(scenario("vault_withheld_before_transition_checkpoint", [known(pre), s2], error="rollback",
                        comment="the account chain vouches for V1 seq 3; the server stops V1 at 2"))
    return out


# ===================================================================================================
# manifest-restore.json
# ===================================================================================================


def restore_vectors():
    out = []
    # Original history: seq 1..6. Device D synced to 5. Owner device synced to 6.
    orig = base_world(commits=2)  # 1..3
    backup = copy.deepcopy(orig)  # the nightly backup: account seq 3, vault heads as now
    d_mid = copy.deepcopy(orig)
    orig.vault_commit(V1, puts=[80])
    orig.account_commit()  # 4
    orig.vault_commit(V2, puts=[81])
    orig.account_commit()  # 5
    d_view = copy.deepcopy(orig)
    orig.vault_commit(V1, puts=[82])
    orig.account_commit()  # 6
    owner_hwm = (6, orig.acct[5]["hash"])

    restored = copy.deepcopy(backup)
    r = restored.restore_manifest(owner_hwm)  # seq 4 on the restored head
    after = copy.deepcopy(restored)
    after.vault_commit(V2, puts=[83])
    after.account_commit()  # seq 5'' after the restore

    # encoding of the restore manifest
    out.append(
        {
            "name": "restore_manifest_encoding",
            "inputs": {
                "op": "account_manifest",
                "fields": account_fields_json(r["fields"]),
                "seed": SEEDS[1].hex(),
                "bundle_kek": restored.bundle_kek().hex(),
                "bundle_recovery": restored.bundle_recovery().hex(),
            },
            "expected": {"body": r["body"].hex(), "manifest": r["bytes"].hex(), "hash": r["hash"].hex()},
            "error": None,
        }
    )
    g = account_fields_json(r["fields"])
    g["vaults"][0]["checkpoint"] = None
    out.append({"name": "restore_sign_refuses_missing_checkpoint",
                "inputs": {"op": "account_manifest", "fields": g, "seed": SEEDS[1].hex(),
                           "bundle_kek": restored.bundle_kek().hex(),
                           "bundle_recovery": restored.bundle_recovery().hex()},
                "expected": None, "error": "missing_checkpoint"})

    d_sync = serve(d_view)  # D: account 5, V1 3, V2 3
    # After a restore the device's vault HWMs are the restore's checkpoints (V1 2, V2 2), so the
    # vault chains are served from there.
    cps = {V1: 2, V2: 2}

    def notice(m, regressed):
        f = m["fields"]
        return {"seq": f["seq"], "writer_device_id": f["writer_device_id"].hex(),
                "created_at_ms": f["created_at_ms"], "regressed": regressed}

    # positive: D (HWM 5) accepts the restore (abandoned 6 >= 5), then a later commit on top of it
    s2 = serve(after, acct_after=3, vault_after=cps)
    out.append(scenario("restore_accepted_by_device_with_newer_hwm", [d_sync, s2],
                        expect_state(after, notice=notice(r, True), events=["restore:4:true"]),
                        comment="account HWM regresses 5 -> restore 4 -> 5''; vault HWMs reset to the checkpoints"))
    s2 = serve(restored, acct_after=3, vault_after=cps)
    out.append(scenario("restore_head_only", [d_sync, s2],
                        expect_state(restored, notice=notice(r, True), events=["restore:4:true"])))
    # abandoned == device HWM exactly
    r6 = copy.deepcopy(backup)
    m6 = r6.restore_manifest((5, d_view.acct[4]["hash"]))
    out.append(scenario("restore_abandoned_equals_hwm", [d_sync, serve(r6, acct_after=3, vault_after=cps)],
                        expect_state(r6, notice=notice(m6, True), events=["restore:4:true"])))
    # a device at the backup point sees the restore in a linked chain
    out.append(scenario("restore_linked_for_device_at_backup_point",
                        [serve(backup), serve(after, acct_after=3, vault_after=cps)],
                        expect_state(after, notice=notice(r, False), events=["restore:4:false"]),
                        comment="device HWM = restored head 3: the restore links, nothing regresses"))

    # negatives
    low = copy.deepcopy(backup)
    low.restore_manifest((4, orig.acct[3]["hash"]))
    out.append(scenario("restore_abandoned_below_hwm", [known(d_view), serve(low, acct_after=3)], error="restore_below_hwm"))
    fork = copy.deepcopy(backup)
    fork.restore_manifest((5, sha256(b"another branch")))
    out.append(scenario("restore_abandoned_hwm_seq_other_hash", [known(d_view), serve(fork, acct_after=3)], error="fork"))
    rogue = copy.deepcopy(backup)
    rogue.restore_manifest(owner_hwm, seed=ROGUE_SEED, tamper=lambda f: f.update(user_ed25519_pk=pk_of(ROGUE_SEED)))
    out.append(scenario("restore_signed_by_unknown_key", [known(d_view), serve(rogue, acct_after=3)],
                        error="restore_unknown_epoch"))
    nxt = copy.deepcopy(backup)
    nxt.restore_manifest(owner_hwm, seed=SEEDS[2],
                         tamper=lambda f: f.update(user_key_epoch=2, user_ed25519_pk=pk_of(SEEDS[2])))
    out.append(scenario("restore_signed_by_unknown_epoch", [known(d_view), serve(nxt, acct_after=3)],
                        error="restore_unknown_epoch"))
    badsig = copy.deepcopy(backup)
    badsig.restore_manifest(owner_hwm, seed=ROGUE_SEED)
    out.append(scenario("restore_names_current_key_bad_signature", [known(d_view), serve(badsig, acct_after=3)],
                        error="bad_signature"))
    nocp = copy.deepcopy(backup)
    nocp.restore_manifest(owner_hwm, drop_cp=V1)
    out.append(scenario("restore_missing_checkpoint", [known(d_view), serve(nocp, acct_after=3)], error="missing_checkpoint"))
    # unlinked chain that isn't a restore
    out.append(scenario("restored_server_without_restore_manifest", [known(d_view), serve(backup, acct_after=2)],
                        error="rollback"))
    # the manifest after the restore doesn't link to it
    broken = copy.deepcopy(after)
    s = serve(broken, acct_after=3)
    s["account_chain"][1] = reseal(broken.acct[4], SEEDS[1], lambda f: f.update(prev_hash=sha256(b"x")))["bytes"].hex()
    s["account_head"] = s["account_chain"][1]
    out.append(scenario("manifest_after_restore_does_not_link", [known(d_view), s], error="fork"))
    # replay of an already-passed restore
    big = copy.deepcopy(backup)
    big.restore_manifest((50, sha256(b"owner far ahead")))
    big.vault_commit(V1, puts=[84])
    big.account_commit()
    big.account_commit()  # 5'', 6''
    out.append(scenario("restore_replayed_after_passing_it",
                        [d_sync, serve(big, acct_after=3, vault_after=cps), serve(big, acct_after=3, vault_after=cps)],
                        error="restore_replayed",
                        comment="device already moved past the restore (HWM 6''); the server serves the chain from it again; abandoned_seq 50 >= 6"))
    # a linked restore is remembered too: serving the chain from it again is a replay
    out.append(scenario("restore_linked_then_replayed",
                        [serve(backup), serve(after, acct_after=3, vault_after=cps),
                         serve(after, acct_after=3, vault_after=cps)],
                        error="restore_replayed",
                        comment="device at the backup point passed the restore through the linked path (HWM 5''); "
                                "the chain from the restore served again must not roll it back"))
    out.append(scenario("restore_linked_then_synced",
                        [serve(backup), serve(after, acct_after=3, vault_after=cps)],
                        expect_state(after, notice=notice(r, False), events=["restore:4:false"]),
                        comment="the state the replay vector starts from: last_restore = the linked restore"))
    # backup older than the last key rotation
    rot = copy.deepcopy(orig)
    rot.rotate()  # epoch 2 at seq 7
    rold = copy.deepcopy(backup)
    rold.restore_manifest((7, rot.acct[6]["hash"]))
    out.append(scenario("restore_from_before_key_rotation", [known(rot), serve(rold, acct_after=3)],
                        error="restore_unknown_epoch",
                        comment="§5.5 residual: the restored state only holds the rotated-out epoch-1 key"))

    # prepare_restore on the owner's device (synced to 6)
    owner_sync = serve(orig)
    restored_sync = serve(backup)
    prep = {
        "op": "prepare_restore",
        "restored": restored_sync,
        "writer_device_id": DEV_B.hex(),
        "created_at_ms": r["fields"]["created_at_ms"],
        "confirmation": "RESTORE",
        "seed": SEEDS[1].hex(),
    }
    exp = expect_state(orig)
    exp["restore_plan"] = {
        "restored_seq": 3,
        "lost_changes": 3,
        "lost_vault_changes": lost_vault_changes(orig, backup),
        "body": r["body"].hex(),
        "manifest": r["bytes"].hex(),
    }
    out.append(scenario("prepare_restore_on_owner_device", [owner_sync, prep], exp,
                        comment="state is unchanged by planning; the plan's signed manifest is the restore manifest above"))
    out.append(scenario("prepare_restore_not_confirmed", [known(orig), dict(prep, confirmation="restore")],
                        error="restore_not_confirmed"))
    out.append(scenario("prepare_restore_not_needed", [known(backup), dict(prep, restored=serve(orig))],
                        error="restore_not_needed"))
    out.append(scenario("prepare_restore_backup_before_rotation", [known(rot), prep], error="restore_unknown_epoch"))

    # Vault-only commits after the backup (item edits move no account seq). The owner's account HWM is
    # in the restored chain, but its vault HWMs are ahead: a restore is needed, or every device would
    # refuse the restored vaults as rollback with no way forward.
    vo = copy.deepcopy(backup)
    vo.vault_commit(V1, puts=[85])
    vo.vault_commit(V1, puts=[86])  # V1 seq 4, the account chain still ends at 3
    rv = copy.deepcopy(backup)
    mv = rv.restore_manifest((3, backup.acct[2]["hash"]))  # seq 4, abandons the shared head 3
    prep_v = dict(prep, created_at_ms=mv["fields"]["created_at_ms"])
    exp = expect_state(vo)
    exp["restore_plan"] = {"restored_seq": 3, "lost_changes": 0, "lost_vault_changes": lost_vault_changes(vo, backup),
                           "body": mv["body"].hex(), "manifest": mv["bytes"].hex()}
    out.append(scenario("prepare_restore_after_vault_only_commits", [serve(vo), prep_v], exp,
                        comment="§5.5 security fix: needed when a vault HWM is ahead of the restored vault chain"))
    out.append(scenario("restore_after_vault_only_commits_accepted",
                        [serve(vo), serve(rv, acct_after=3, vault_after=cps)],
                        expect_state(rv, notice=notice(mv, True), events=["restore:4:true"]),
                        comment="other devices take it through the linked path; regressed, since a vault HWM went back"))
    out.append(scenario("restored_vaults_without_restore_manifest",
                        [known(vo), serve(backup, acct_after=3, vault_after={V1: 2, V2: 2})],
                        error="rollback", comment="what every device sees before the owner signs the restore"))
    # Same seq, other hash: the backup's V1 seq 3 isn't the one the owner verified.
    rb = copy.deepcopy(backup)
    rb.vault_commit(V1, puts=[87])  # the backup holds 3'
    ob = copy.deepcopy(backup)
    ob.vault_commit(V1, puts=[88])  # the owner verified 3
    rbm = copy.deepcopy(rb)
    mb = rbm.restore_manifest((3, backup.acct[2]["hash"]))
    exp = expect_state(ob)
    exp["restore_plan"] = {"restored_seq": 3, "lost_changes": 0, "lost_vault_changes": 0,
                           "body": mb["body"].hex(), "manifest": mb["bytes"].hex()}
    out.append(scenario("prepare_restore_vault_off_chain_same_seq",
                        [serve(ob), dict(prep, restored=serve(rb), created_at_ms=mb["fields"]["created_at_ms"])], exp,
                        comment="the restored V1 has another manifest at the owner's V1 HWM seq: needed"))
    out.append(scenario("prepare_restore_not_needed_vaults_on_chain",
                        [known(backup), dict(prep, restored=serve(vo))], error="restore_not_needed",
                        comment="the 'restored' state extends every HWM this device has"))
    return out


def lost_vault_changes(owner, restored):
    """Vault manifests the owner device saw beyond the restored vault heads, summed over vaults."""
    return sum(max(0, len(owner.vault[v]) - len(restored.vault.get(v, []))) for v in owner.vault)


# ===================================================================================================


def write(outdir, stem, construction, spec, vectors):
    names = [v["name"] for v in vectors]
    assert len(names) == len(set(names)), [n for n in names if names.count(n) > 1]
    doc = {
        "construction": construction,
        "spec": spec,
        "version": 1,
        "source": "tests/vectors/gen/manifest_gen.py (Python `cryptography` Ed25519 + hashlib; error codes hand-written)",
        "vectors": vectors,
    }
    # One vector per line: compact, but diffs stay per vector.
    head = json.dumps({k: v for k, v in doc.items() if k != "vectors"}, ensure_ascii=False)[:-1]
    body = ",\n".join("  " + json.dumps(v, ensure_ascii=False, separators=(",", ":")) for v in vectors)
    (outdir / (stem + ".json")).write_text(head + ', "vectors": [\n' + body + "\n]}\n")


def main():
    outdir = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    write(outdir, "manifest", "manifest", "crypto.md §5.1–§5.3, §5.6",
          construction_vectors() + manifest_scenarios())
    write(outdir, "manifest-epoch", "manifest-epoch", "crypto.md §5.4", epoch_vectors())
    write(outdir, "manifest-restore", "manifest-restore", "crypto.md §5.5", restore_vectors())


if __name__ == "__main__":
    main()
