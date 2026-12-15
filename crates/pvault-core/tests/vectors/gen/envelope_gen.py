#!/usr/bin/env python3
"""Generates item-envelope.json (crypto.md §4) and attachment-stream.json (crypto.md §6).

Independent of the Rust code under test (brief: no circular vectors):

- XChaCha20-Poly1305 comes from PyNaCl (libsodium's crypto_aead_xchacha20poly1305_ietf_*), and every
  seal is cross-checked against a second construction: HChaCha20 written here from
  draft-irtf-cfrg-xchacha-03 §2.2 (checked against its §2.2.1 test vector) feeding pyca/cryptography's
  IETF ChaCha20-Poly1305 (RFC 8439). The two must agree byte for byte.
- STREAM is written here from Hoang–Reyhanitabar–Rogaway–Vizár 2015 (ePrint 2015/189) as instantiated
  by the `aead-stream` crate's `StreamBE32` docs: nonce = prefix (19) ‖ counter u32 big-endian ‖
  last_flag u8, every chunk sealed with the same AD, the final chunk with last_flag = 1.
- Byte layouts (AD, framing, blob) are transcribed from crypto.md §1.1, §4.1, §4.2 and §6.

All inputs are synthetic and deterministic (SHA-256 of a label), so re-running the script reproduces
the JSON files exactly. Usage (from this directory, in a venv with `cryptography` and `pynacl`):

    python3 -I envelope_gen.py ..        # writes ../item-envelope.json and ../attachment-stream.json

Last run 2026-11-12 with Python 3.13, cryptography 50.0.2, PyNaCl 1.6.2.
"""

import hashlib
import json
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_decrypt,
    crypto_aead_xchacha20poly1305_ietf_encrypt,
)

# --- XChaCha20-Poly1305, two independent ways ---------------------------------------------------

MASK = 0xFFFFFFFF


def _rotl(v, c):
    return ((v << c) & MASK) | (v >> (32 - c))


def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & MASK
    s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK
    s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK
    s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK
    s[b] = _rotl(s[b] ^ s[c], 7)


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    """draft-irtf-cfrg-xchacha-03 §2.2."""
    assert len(key) == 32 and len(nonce16) == 16
    s = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    s += list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    for _ in range(10):
        _qr(s, 0, 4, 8, 12)
        _qr(s, 1, 5, 9, 13)
        _qr(s, 2, 6, 10, 14)
        _qr(s, 3, 7, 11, 15)
        _qr(s, 0, 5, 10, 15)
        _qr(s, 1, 6, 11, 12)
        _qr(s, 2, 7, 8, 13)
        _qr(s, 3, 4, 9, 14)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


# draft-irtf-cfrg-xchacha-03 §2.2.1
assert (
    hchacha20(bytes(range(32)), bytes.fromhex("000000090000004a0000000031415927")).hex()
    == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
)


def xseal(key: bytes, nonce: bytes, ad: bytes, pt: bytes) -> bytes:
    """XChaCha20-Poly1305 seal, returns ciphertext ‖ tag. Both implementations must agree."""
    assert len(key) == 32 and len(nonce) == 24
    a = crypto_aead_xchacha20poly1305_ietf_encrypt(pt, ad, nonce, key)
    sub = hchacha20(key, nonce[:16])
    b = ChaCha20Poly1305(sub).encrypt(b"\0\0\0\0" + nonce[16:], pt, ad)
    assert a == b, "libsodium XChaCha20-Poly1305 and HChaCha20+RFC 8439 disagree"
    assert crypto_aead_xchacha20poly1305_ietf_decrypt(a, ad, nonce, key) == pt
    return a


# draft-irtf-cfrg-xchacha-03 Appendix A.3.1 (AEAD_XChaCha20_Poly1305)
_A31 = xseal(
    bytes(range(0x80, 0xA0)),
    bytes(range(0x40, 0x58)),
    bytes.fromhex("50515253c0c1c2c3c4c5c6c7"),
    b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
    b"sunscreen would be it.",
)
assert _A31[-16:].hex() == "c0875924c1c7987947deafd8780acf49", "draft A.3.1 tag"
assert _A31[:16].hex() == "bd6d179d3e83d43b9576579493c0e939", "draft A.3.1 ciphertext"

# --- encoding (crypto.md §1.1, §1.2) ------------------------------------------------------------

FMT = b"\x01"


def tag(name: str) -> bytes:
    return name.encode("ascii") + b"\0"


def u16(v):
    return struct.pack(">H", v)


def u32(v):
    return struct.pack(">I", v)


def u64(v):
    return struct.pack(">Q", v)


def det(label: str, n: int) -> bytes:
    """Deterministic synthetic bytes."""
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"pvault-test-vectors/envelope/{label}/{i}".encode()).digest()
        i += 1
    return out[:n]


def h(b: bytes) -> str:
    return b.hex()


# --- item envelope (crypto.md §4) ---------------------------------------------------------------

def item_key_ad(vault_id, item_id, epoch):
    return tag("pvault/v1/item-key") + vault_id + item_id + u32(epoch)


PART_TAGS = {"overview": "pvault/v1/item/overview", "details": "pvault/v1/item/details"}


def part_ad(part, vault_id, item_id, item_type, revision):
    return tag(PART_TAGS[part]) + FMT + vault_id + item_id + u16(item_type) + u64(revision)


def padded_len(n):
    framed = 4 + n
    return max(256, -(-framed // 256) * 256)


def frame(payload: bytes) -> bytes:
    p = u32(len(payload)) + payload
    return p + b"\0" * (padded_len(len(payload)) - len(p))


def wrap(vault_key, nonce, vault_id, item_id, epoch, item_key):
    return nonce + xseal(vault_key, nonce, item_key_ad(vault_id, item_id, epoch), item_key)


def seal_framed(item_key, nonce, ad, framed):
    return nonce + xseal(item_key, nonce, ad, framed)


def item_vectors():
    vk = det("vault-key", 32)
    vk2 = det("vault-key-2", 32)
    ik = det("item-key", 32)
    vid = det("vault-id", 16)
    iid = det("item-id", 16)
    iid2 = det("item-id-2", 16)
    vs = []

    # Every vector names its vault_key_epoch (crypto.md §3.3: it starts at 1 and 0 is refused, even by
    # the part functions, whose AD doesn't include it).
    def ctx_inputs(vault_id=vid, item_id=iid, item_type=1, revision=1, epoch=1):
        d = {"vault_id": h(vault_id), "item_id": h(item_id)}
        if item_type is not None:
            d["item_type"] = item_type
            d["revision"] = revision
        d["vault_key_epoch"] = epoch
        return d

    # Positive: ItemKey wrap.
    for name, epoch in [("epoch-1", 1), ("epoch-7", 7)]:
        n = det(f"wrap-nonce-{name}", 24)
        vs.append({
            "name": f"wrap_item_key/{name}",
            "inputs": {"op": "wrap_item_key", "vault_key": h(vk), "item_key": h(ik),
                       **ctx_inputs(item_type=None, epoch=epoch)},
            "rng": [h(n)],
            "expected": {"ad": h(item_key_ad(vid, iid, epoch)),
                         "wrapped_item_key": h(wrap(vk, n, vid, iid, epoch, ik))},
            "error": None,
        })

    # Positive: parts, across the padding boundaries (0, 1, 252 = exactly one block, 253, 600).
    cases = [
        ("overview", 0, 1, 1),
        ("overview", 1, 1, 1),
        ("overview", 252, 1, 1),
        ("overview", 253, 1, 1),
        ("details", 0, 1, 1),
        ("details", 600, 2, 5),
        ("details", 253, 0xFFFF, 0x0102030405060708),
    ]
    for part, n_payload, item_type, revision in cases:
        payload = det(f"payload-{part}-{n_payload}", n_payload)
        n = det(f"part-nonce-{part}-{n_payload}", 24)
        ad = part_ad(part, vid, iid, item_type, revision)
        fr = frame(payload)
        vs.append({
            "name": f"seal_part/{part}/len-{n_payload}",
            "inputs": {"op": "seal_part", "item_key": h(ik), "part": part,
                       **ctx_inputs(item_type=item_type, revision=revision), "payload": h(payload)},
            "rng": [h(n)],
            "expected": {"ad": h(ad), "plaintext": h(fr), "blob": h(seal_framed(ik, n, ad, fr))},
            "error": None,
        })

    # Positive: a whole record; draws wrap, overview, details nonces in that order.
    ov = det("record-overview", 40)
    de = det("record-details", 300)
    n1, n2, n3 = (det(f"record-nonce-{i}", 24) for i in range(3))
    vs.append({
        "name": "seal_item/record",
        "inputs": {"op": "seal_item", "vault_key": h(vk), "item_key": h(ik),
                   **ctx_inputs(item_type=1, revision=3, epoch=2),
                   "overview": h(ov), "details": h(de)},
        "rng": [h(n1), h(n2), h(n3)],
        "expected": {
            "wrapped_item_key": h(wrap(vk, n1, vid, iid, 2, ik)),
            "overview": h(seal_framed(ik, n2, part_ad("overview", vid, iid, 1, 3), frame(ov))),
            "details": h(seal_framed(ik, n3, part_ad("details", vid, iid, 1, 3), frame(de))),
        },
        "error": None,
    })

    # Negative: a valid overview blob for (vid, iid, type 1, revision 1), opened in the wrong slot.
    payload = det("neg-payload", 20)
    n = det("neg-nonce", 24)
    blob = seal_framed(ik, n, part_ad("overview", vid, iid, 1, 1), frame(payload))

    def neg_open(name, comment, part="overview", b=blob, code="decrypt_failed", **ctx):
        vs.append({
            "name": name, "comment": comment,
            "inputs": {"op": "open_part", "item_key": h(ik), "part": part,
                       **ctx_inputs(**ctx), "blob": h(b)},
            "rng": [], "expected": None, "error": code,
        })

    vs.append({
        "name": "open_part/control",
        "comment": "the blob every open_part negative below starts from, opened correctly",
        "inputs": {"op": "open_part", "item_key": h(ik), "part": "overview", **ctx_inputs(),
                   "blob": h(blob)},
        "rng": [], "expected": {"payload": h(payload)}, "error": None,
    })
    neg_open("open_part/swapped-part-tag-overview-as-details", "overview blob opened as details",
             part="details")
    neg_open("open_part/swapped-item-id", "overview of item A served in item B's slot", item_id=iid2)
    neg_open("open_part/swapped-vault-id", "moved to another vault", vault_id=det("vault-id-2", 16))
    neg_open("open_part/wrong-revision", "revision 2 claimed for a revision-1 blob", revision=2)
    neg_open("open_part/wrong-item-type", "type confusion: login read as type 2", item_type=2)
    neg_open("open_part/truncated", "shorter than nonce + tag", b=blob[:39], code="truncated")
    neg_open("open_part/tag-only", "nonce + tag, no ciphertext", b=blob[:24] + blob[-16:])
    flipped = bytearray(blob)
    flipped[30] ^= 0x01
    neg_open("open_part/bit-flip", "one ciphertext bit flipped", b=bytes(flipped))
    neg_open("open_part/revision-zero", "revisions start at 1", revision=0,
             code="invalid_revision")

    # Swapped part tag the other way: a details blob opened as overview.
    dblob = seal_framed(ik, det("neg-nonce-d", 24), part_ad("details", vid, iid, 1, 1),
                        frame(payload))
    neg_open("open_part/swapped-part-tag-details-as-overview", "details blob opened as overview", b=dblob)

    # Negative: authentic ciphertext (sealed with the right key and AD) over a bad framing.
    ad = part_ad("overview", vid, iid, 1, 1)
    bad = bytearray(frame(payload))
    bad[200] = 0x01
    neg_open("open_part/bad-padding-nonzero-byte", "a padding byte is 0x01",
             b=seal_framed(ik, det("bad-pad-1", 24), ad, bytes(bad)), code="bad_padding")
    long = frame(payload) + b"\0" * 256
    neg_open("open_part/bad-padding-extra-block", "512 B plaintext for a 20 B payload "
             "(not the minimal multiple of 256)",
             b=seal_framed(ik, det("bad-pad-2", 24), ad, long), code="bad_padding")
    odd = frame(payload)[:200]
    neg_open("open_part/bad-padding-not-multiple", "200 B plaintext (not a multiple of 256)",
             b=seal_framed(ik, det("bad-pad-3", 24), ad, odd), code="bad_padding")
    big_len = u32(253) + b"\x61" * 252
    neg_open("open_part/bad-frame-length", "len = 253 in a 256 B plaintext (len > total - 4)",
             b=seal_framed(ik, det("bad-pad-4", 24), ad, big_len), code="bad_frame_length")
    neg_open("open_part/empty-plaintext", "0 B plaintext, no length prefix",
             b=seal_framed(ik, det("bad-pad-5", 24), ad, b""), code="bad_frame_length")

    # Negative: the ItemKey wrap.
    wn = det("neg-wrap-nonce", 24)
    wrapped = wrap(vk, wn, vid, iid, 1, ik)

    def neg_unwrap(name, comment, key=vk, w=wrapped, code="decrypt_failed", **ctx):
        c = {"item_type": None, "epoch": 1}
        c.update(ctx)
        vs.append({
            "name": name, "comment": comment,
            "inputs": {"op": "unwrap_item_key", "vault_key": h(key), **ctx_inputs(**c),
                       "wrapped_item_key": h(w)},
            "rng": [], "expected": None, "error": code,
        })

    neg_unwrap("unwrap_item_key/swapped-item-id", "item A's wrapped key in item B's slot",
               item_id=iid2)
    neg_unwrap("unwrap_item_key/wrong-epoch", "wrapped under epoch 1, claimed epoch 2", epoch=2)
    neg_unwrap("unwrap_item_key/wrong-vault-key", "another vault's key", key=vk2)
    neg_unwrap("unwrap_item_key/short", "71 bytes", w=wrapped[:71], code="wrapped_key_length")
    # vault_key_epoch 0 (crypto.md §3.3: writers must not use it): refused before any AEAD call. The
    # blob is a genuine wrap under epoch 0, so only the epoch check can refuse it.
    neg_unwrap("unwrap_item_key/vault-key-epoch-zero", "vault_key_epoch 0 is refused even for a "
               "blob that would open under it", w=wrap(vk, wn, vid, iid, 0, ik), epoch=0,
               code="invalid_vault_key_epoch")
    vs.append({
        "name": "wrap_item_key/vault-key-epoch-zero",
        "comment": "crypto.md §3.3: refused before the nonce is drawn",
        "inputs": {"op": "wrap_item_key", "vault_key": h(vk), "item_key": h(ik),
                   **ctx_inputs(item_type=None, epoch=0)},
        "rng": [], "expected": None, "error": "invalid_vault_key_epoch",
    })
    neg_open("open_part/vault-key-epoch-zero", "vault_key_epoch 0 refused before decryption",
             epoch=0, code="invalid_vault_key_epoch")

    # Negative: sealing revision 0 is refused before any draw.
    vs.append({
        "name": "seal_part/revision-zero",
        "inputs": {"op": "seal_part", "item_key": h(ik), "part": "overview",
                   **ctx_inputs(revision=0), "payload": ""},
        "rng": [], "expected": None, "error": "invalid_revision",
    })
    vs.append({
        "name": "seal_part/vault-key-epoch-zero",
        "inputs": {"op": "seal_part", "item_key": h(ik), "part": "overview",
                   **ctx_inputs(epoch=0), "payload": ""},
        "rng": [], "expected": None, "error": "invalid_vault_key_epoch",
    })

    return vs


# --- attachments: STREAM (crypto.md §6) ---------------------------------------------------------

CHUNK = 65536
MAGIC = b"PVA1"


def att_ad(vault_id, item_id, attachment_id, chunk_size=CHUNK):
    return tag("pvault/v1/attachment") + FMT + vault_id + item_id + attachment_id + u32(chunk_size)


def stream_nonce(prefix, counter, last):
    assert len(prefix) == 19
    return prefix + u32(counter) + (b"\x01" if last else b"\x00")


def seal_chunk(key, prefix, ad, counter, last, pt):
    return xseal(key, stream_nonce(prefix, counter, last), ad, pt)


def chunks_of(pt: bytes):
    """max(1, ceil(n / 64 KiB)) chunks; the last is 1..64 KiB, empty only for the empty file."""
    if not pt:
        return [b""]
    return [pt[i:i + CHUNK] for i in range(0, len(pt), CHUNK)]


def stream_blob(key, prefix, ad, pt, fmt=FMT, magic=MAGIC):
    parts = chunks_of(pt)
    out = magic + fmt + prefix
    for i, c in enumerate(parts):
        out += seal_chunk(key, prefix, ad, i, i == len(parts) - 1, c)
    return out


def pattern(n):
    return bytes(i % 251 for i in range(n))


def attachment_vectors():
    key = det("attachment-key", 32)
    vid = det("att-vault-id", 16)
    iid = det("att-item-id", 16)
    aid = det("att-attachment-id", 16)
    ad = att_ad(vid, iid, aid)
    vs = []
    base = {"key": h(key), "vault_id": h(vid), "item_id": h(iid), "attachment_id": h(aid),
            "chunk_size": CHUNK}

    for n in [0, 1, CHUNK, CHUNK + 1]:
        prefix = det(f"prefix-{n}", 19)
        blob = stream_blob(key, prefix, ad, pattern(n))
        nchunks = max(1, -(-n // CHUNK))
        assert len(blob) == 24 + n + 16 * nchunks
        vs.append({
            "name": f"encrypt/len-{n}",
            "comment": f"{nchunks} chunk(s); plaintext byte i = i mod 251",
            "inputs": {"op": "encrypt", **base, "plaintext_len": n},
            "rng": [h(prefix)],
            "expected": {"ad": h(ad), "blob": h(blob),
                         "blob_hash": h(hashlib.sha256(blob).digest()), "blob_len": len(blob)},
            "error": None,
        })

    def neg(name, comment, blob, code="decrypt_failed", blob_hash=None, **over):
        inputs = {"op": "decrypt", **base, **over, "blob": h(blob),
                  "blob_hash": h(blob_hash if blob_hash is not None
                                 else hashlib.sha256(blob).digest())}
        vs.append({"name": name, "comment": comment, "inputs": inputs, "rng": [],
                   "expected": None, "error": code})

    hash_note = " blob_hash is SHA-256 of this blob, so only STREAM can reject it."
    p = det("neg-prefix", 19)
    one = stream_blob(key, p, ad, pattern(1))
    full = stream_blob(key, p, ad, pattern(CHUNK))
    two = stream_blob(key, p, ad, pattern(CHUNK + 1))
    c0 = two[24:24 + CHUNK + 16]
    hdr = two[:24]

    # Truncated.
    neg("decrypt/truncated-drop-last-chunk", "64 KiB + 1 file with its last chunk removed; the full "
        "first chunk is then opened as last." + hash_note, hdr + c0)
    neg("decrypt/truncated-mid-chunk", "1-byte file minus its final byte." + hash_note, one[:-1])
    neg("decrypt/truncated-header-only", "header, no chunk", one[:24], code="truncated")
    neg("decrypt/truncated-inside-header", "10 bytes", one[:10], code="truncated")

    # Reordered: a 128 KiB file (two full chunks, the second last) with the chunks swapped.
    four = stream_blob(key, p, ad, pattern(2 * CHUNK))
    a, b = four[24:24 + CHUNK + 16], four[24 + CHUNK + 16:]
    assert len(a) == len(b) == CHUNK + 16
    neg("decrypt/reordered", "128 KiB file, chunk 1 before chunk 0." + hash_note, four[:24] + b + a)
    neg("decrypt/reordered-counter-offset", "1-byte file whose only chunk was sealed at counter 1 "
        "(as if chunk 0 were dropped)." + hash_note,
        one[:24] + seal_chunk(key, p, ad, 1, True, pattern(1)))

    # Extended after the last chunk.
    ext = full + seal_chunk(key, p, ad, 1, True, b"\x2a")
    neg("decrypt/extended-after-last", "64 KiB file (one full last chunk) followed by a validly "
        "sealed chunk at counter 1 with last_flag 1; the first chunk is then opened as non-last."
        + hash_note, ext)
    neg("decrypt/extended-duplicate-last", "1-byte file with its last chunk appended again."
        + hash_note, one + one[24:])

    # Last flag missing.
    neg("decrypt/last-flag-missing-single", "1-byte file whose only chunk was sealed with "
        "last_flag 0." + hash_note, one[:24] + seal_chunk(key, p, ad, 0, False, pattern(1)))
    neg("decrypt/last-flag-missing-two-chunks", "64 KiB + 1 file whose final chunk was sealed with "
        "last_flag 0." + hash_note,
        hdr + c0 + seal_chunk(key, p, ad, 1, False, pattern(CHUNK + 1)[CHUNK:]))

    # Authentic but non-canonical: 64 KiB as a full non-last chunk plus an empty last chunk.
    nc = (full[:24] + seal_chunk(key, p, ad, 0, False, pattern(CHUNK))
          + seal_chunk(key, p, ad, 1, True, b""))
    neg("decrypt/noncanonical-empty-last-chunk", "64 KiB file as a full non-last chunk plus an "
        "empty last chunk; a valid STREAM, but not the canonical chunking (crypto.md §6 as "
        "pinned by these vectors).", nc, code="noncanonical_chunking")

    # Wrong context (AD).
    neg("decrypt/wrong-attachment-id", "blob opened under another attachment_id." + hash_note,
        one, attachment_id=h(det("att-attachment-id-2", 16)))
    neg("decrypt/wrong-item-id", "blob moved to another item." + hash_note, one,
        item_id=h(det("att-item-id-2", 16)))
    neg("decrypt/chunk-size-in-ad", "sealed with chunk_size 4096 in the AD, opened as 65536."
        + hash_note, stream_blob(key, p, att_ad(vid, iid, aid, 4096), pattern(1)))
    neg("decrypt/wrong-key", "another AttachmentKey." + hash_note, one,
        key=h(det("attachment-key-2", 32)))

    # Header and parameters.
    neg("decrypt/bad-magic", "magic PVA2", b"PVA2" + one[4:], code="bad_magic")
    neg("decrypt/unsupported-format", "fmt 0x02", one[:4] + b"\x02" + one[5:],
        code="unsupported_format")
    neg("decrypt/unsupported-chunk-size", "AttachmentRef.chunk_size 4096", one,
        code="unsupported_chunk_size", chunk_size=4096)
    neg("decrypt/blob-hash-mismatch", "authentic blob, but not the one the item pins",
        one, code="blob_hash_mismatch", blob_hash=hashlib.sha256(b"another blob").digest())
    return vs


def main():
    out_dir = Path(sys.argv[1] if len(sys.argv) > 1 else "..")
    files = {
        "item-envelope.json": {
            "construction": "item-envelope", "spec": "crypto.md §4", "version": 1,
            "source": "tests/vectors/gen/envelope_gen.py (PyNaCl XChaCha20-Poly1305, cross-checked "
                      "against HChaCha20 + pyca/cryptography ChaCha20-Poly1305). inputs.op selects "
                      "the operation; ids and keys are synthetic.",
            "vectors": item_vectors(),
        },
        "attachment-stream.json": {
            "construction": "attachment-stream", "spec": "crypto.md §6", "version": 1,
            "source": "tests/vectors/gen/envelope_gen.py (STREAM written from ePrint 2015/189 and "
                      "the aead-stream StreamBE32 nonce layout over PyNaCl XChaCha20-Poly1305). "
                      "Plaintext byte i of an encrypt vector is i mod 251. inputs.op selects the "
                      "operation; ids and keys are synthetic.",
            "vectors": attachment_vectors(),
        },
    }
    for name, content in files.items():
        (out_dir / name).write_text(json.dumps(content, indent=2, ensure_ascii=False) + "\n")
        print(f"wrote {out_dir / name}: {len(content['vectors'])} vectors")


if __name__ == "__main__":
    main()
