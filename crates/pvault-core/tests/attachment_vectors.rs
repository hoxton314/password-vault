//! `attachment-stream.json` (crypto.md §6, §13). Expected values come from
//! `tests/vectors/gen/envelope_gen.py` (STREAM written in Python over PyNaCl), never from this crate.

mod common;

use common::{Vector, VectorFile, assert_hex_eq};
use pvault_core::attachment::{
    AttachmentContext, AttachmentDecryptor, AttachmentEncryptor, AttachmentError, AttachmentKey,
    attachment_ad, blob_len, decrypt_attachment, plaintext_len,
};
use pvault_core::encoding::{AttachmentId, ItemId, VaultId};
use pvault_core::secret::SecretKey;

fn key(v: &Vector) -> AttachmentKey {
    AttachmentKey::from_secret(SecretKey::from_array(v.input_array("key")))
}

fn ctx(v: &Vector) -> AttachmentContext {
    AttachmentContext {
        vault_id: VaultId::from_bytes(v.input_array("vault_id")),
        item_id: ItemId::from_bytes(v.input_array("item_id")),
        attachment_id: AttachmentId::from_bytes(v.input_array("attachment_id")),
    }
}

fn chunk_size(v: &Vector) -> u32 {
    u32::try_from(v.input_u64("chunk_size")).unwrap()
}

/// The generator's plaintext: byte i = i mod 251.
fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

/// Streams `blob` through the decryptor in `piece`-sized inputs; returns the plaintext.
fn decrypt_in_pieces(v: &Vector, blob: &[u8], piece: usize) -> Result<Vec<u8>, AttachmentError> {
    let mut dec = AttachmentDecryptor::new(&key(v), &ctx(v), chunk_size(v))?;
    let mut out = Vec::new();
    for c in blob.chunks(piece.max(1)) {
        dec.update(c, |p| out.extend_from_slice(p))?;
    }
    let hash = v.input_array::<32>("blob_hash");
    dec.finish(&hash, |p| out.extend_from_slice(p))?;
    Ok(out)
}

fn run_encrypt(v: &Vector) {
    let n = usize::try_from(v.input_u64("plaintext_len")).unwrap();
    let pt = pattern(n);
    assert_hex_eq(&attachment_ad(&ctx(v)), v.expected_str("ad"), &v.name);

    // Feed the plaintext in a few different piece sizes; the blob must be identical each time.
    for piece in [n.max(1), 1000, 65_536, 65_537] {
        let mut rng = v.strict_rng();
        let mut enc = AttachmentEncryptor::new(&key(v), &ctx(v), &mut rng).unwrap();
        assert!(rng.is_exhausted(), "{}: unused rng", v.name);
        let mut blob = Vec::new();
        for c in pt.chunks(piece) {
            enc.update(c, &mut blob).unwrap();
        }
        let s = enc.finish(&mut blob).unwrap();
        assert_hex_eq(
            &blob,
            v.expected_str("blob"),
            &format!("{} piece={piece}", v.name),
        );
        assert_hex_eq(&s.blob_hash, v.expected_str("blob_hash"), &v.name);
        assert_eq!(s.blob_len, v.expected_u64("blob_len"), "{}", v.name);
        assert_eq!(s.plaintext_len, n as u64);
        assert_eq!(s.chunk_size, 65_536);
        assert_eq!(blob_len(n as u64), Some(s.blob_len));
        assert_eq!(plaintext_len(s.blob_len), Some(n as u64));
    }

    // And decrypt the generator's blob back, whole and in pieces.
    let blob = v.expected_hex("blob");
    let hash = v.expected_array::<32>("blob_hash");
    let d = decrypt_attachment(&key(v), &ctx(v), chunk_size(v), &blob, &hash).unwrap();
    assert_eq!(d.expose_secret(), pt.as_slice(), "{}", v.name);
    for piece in [3usize, 65_552, 65_553] {
        let mut dec = AttachmentDecryptor::new(&key(v), &ctx(v), chunk_size(v)).unwrap();
        let mut out = Vec::new();
        for c in blob.chunks(piece) {
            dec.update(c, |p| out.extend_from_slice(p)).unwrap();
        }
        let s = dec.finish(&hash, |p| out.extend_from_slice(p)).unwrap();
        assert_eq!(out, pt, "{} piece={piece}", v.name);
        assert_eq!(s.plaintext_len, n as u64);
    }
}

fn run_decrypt(v: &Vector) -> AttachmentError {
    let blob = v.input_hex("blob");
    let hash = v.input_array::<32>("blob_hash");
    let whole =
        decrypt_attachment(&key(v), &ctx(v), chunk_size(v), &blob, &hash).expect_err(&v.name);
    // The streaming path must reach the same verdict whatever the input piece size.
    for piece in [1usize, 24, 4096, 65_553] {
        if piece == 1 && blob.len() > 4096 {
            continue; // slow in debug builds; the other sizes cover the same boundaries
        }
        let e = decrypt_in_pieces(v, &blob, piece).expect_err(&v.name);
        assert_eq!(e.code(), whole.code(), "{} piece={piece}", v.name);
    }
    whole
}

#[test]
fn attachment_stream_vectors() {
    let file = VectorFile::load("attachment-stream");
    file.check_header("attachment-stream", "crypto.md §6");
    let (mut pos, mut neg) = (0, 0);
    for v in &file.vectors {
        match (v.input_str("op"), v.error.as_deref()) {
            ("encrypt", None) => {
                run_encrypt(v);
                pos += 1;
            }
            ("decrypt", Some(code)) => {
                assert_eq!(run_decrypt(v).code(), code, "{}", v.name);
                neg += 1;
            }
            (op, err) => panic!("{}: unexpected op {op} / error {err:?}", v.name),
        }
    }
    assert!(pos >= 4 && neg >= 15, "{pos} positive, {neg} negative");
}

#[test]
fn spec_cases_are_present() {
    // crypto.md §13: sizes 0, 1, 64 KiB, 64 KiB + 1; truncated, reordered, extended, last flag missing.
    let file = VectorFile::load("attachment-stream");
    for n in [0u64, 1, 65_536, 65_537] {
        assert!(
            file.positive().any(|v| v.input_u64("plaintext_len") == n),
            "missing size {n}"
        );
    }
    for needle in ["truncated", "reordered", "extended", "last-flag-missing"] {
        assert!(
            file.negative().any(|v| v.name.contains(needle)),
            "missing {needle}"
        );
    }
}
