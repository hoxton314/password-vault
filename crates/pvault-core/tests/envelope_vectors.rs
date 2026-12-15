//! `item-envelope.json` (crypto.md §4, §13). Expected values come from
//! `tests/vectors/gen/envelope_gen.py` (PyNaCl + an HChaCha20/pyca cross-check), never from this crate.

mod common;

use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use common::{Vector, VectorFile, assert_hex_eq};
use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::envelope::{
    EnvelopeError, ItemContext, ItemKey, Part, WRAPPED_ITEM_KEY_LEN, item_key_ad, open_part,
    part_ad, seal_item, seal_part, unwrap_item_key, wrap_item_key,
};
use pvault_core::keys::VaultKey;
use pvault_core::secret::SecretKey;

fn key(v: &Vector, name: &str) -> SecretKey {
    SecretKey::from_array(v.input_array::<32>(name))
}

fn vault_key(v: &Vector) -> VaultKey {
    VaultKey::from_secret(key(v, "vault_key"))
}

fn item_key(v: &Vector) -> ItemKey {
    ItemKey::from_secret(key(v, "item_key"))
}

fn ctx(v: &Vector) -> ItemContext {
    let opt = |k: &str, default: u64| {
        if v.has_input(k) {
            v.input_u64(k)
        } else {
            default
        }
    };
    ItemContext {
        vault_id: VaultId::from_bytes(v.input_array("vault_id")),
        item_id: ItemId::from_bytes(v.input_array("item_id")),
        // The wrap vectors carry no type or revision; the wrap AD doesn't use them.
        item_type: u16::try_from(opt("item_type", 1)).unwrap(),
        revision: opt("revision", 1),
        vault_key_epoch: u32::try_from(opt("vault_key_epoch", 0)).unwrap(),
    }
}

fn part(v: &Vector) -> Part {
    match v.input_str("part") {
        "overview" => Part::Overview,
        "details" => Part::Details,
        other => panic!("{}: unknown part {other}", v.name),
    }
}

/// Decrypts a part blob with the raw AEAD (bypassing the module) to check the framing bytes.
fn raw_open(key: &[u8; 32], ad: &[u8], blob: &[u8]) -> Vec<u8> {
    let (nonce, rest) = blob.split_at(24);
    let mut buf = rest.to_vec();
    XChaCha20Poly1305::new(key.into())
        .decrypt_in_place(
            &XNonce::try_from(nonce).unwrap(),
            ad,
            &mut buf as &mut dyn chacha20poly1305::aead::Buffer,
        )
        .unwrap();
    buf
}

fn run(v: &Vector) -> Result<(), EnvelopeError> {
    let c = ctx(v);
    match v.input_str("op") {
        "wrap_item_key" => {
            let mut rng = v.strict_rng();
            let w = wrap_item_key(&vault_key(v), &c, &item_key(v), &mut rng)?;
            assert!(rng.is_exhausted(), "{}: unused rng", v.name);
            assert_hex_eq(
                &item_key_ad(&c.vault_id, &c.item_id, c.vault_key_epoch),
                v.expected_str("ad"),
                &v.name,
            );
            assert_hex_eq(&w, v.expected_str("wrapped_item_key"), &v.name);
            let back = unwrap_item_key(&vault_key(v), &c, &w)?;
            assert!(back == item_key(v), "{}: unwrap", v.name);
        }
        "unwrap_item_key" => {
            let k = unwrap_item_key(&vault_key(v), &c, &v.input_hex("wrapped_item_key"))?;
            assert!(k == item_key(v), "{}", v.name);
        }
        "seal_part" => {
            let mut rng = v.strict_rng();
            let payload = v.input_hex("payload");
            let blob = seal_part(&item_key(v), part(v), &c, &payload, &mut rng)?;
            assert!(rng.is_exhausted(), "{}: unused rng", v.name);
            let ad = part_ad(part(v), &c);
            assert_hex_eq(&ad, v.expected_str("ad"), &v.name);
            assert_hex_eq(&blob, v.expected_str("blob"), &v.name);
            assert_hex_eq(
                &raw_open(&v.input_array("item_key"), &ad, &blob),
                v.expected_str("plaintext"),
                &v.name,
            );
            let back = open_part(&item_key(v), part(v), &c, &blob)?;
            assert_eq!(back.expose_secret(), payload.as_slice(), "{}", v.name);
        }
        "open_part" => {
            let p = open_part(&item_key(v), part(v), &c, &v.input_hex("blob"))?;
            assert_hex_eq(p.expose_secret(), v.expected_str("payload"), &v.name);
        }
        "seal_item" => {
            let mut rng = v.strict_rng();
            let (ov, de) = (v.input_hex("overview"), v.input_hex("details"));
            let s = seal_item(&vault_key(v), &c, &item_key(v), &ov, &de, &mut rng)?;
            assert!(rng.is_exhausted(), "{}: unused rng", v.name);
            assert_eq!(s.wrapped_item_key.len(), WRAPPED_ITEM_KEY_LEN);
            assert_hex_eq(
                &s.wrapped_item_key,
                v.expected_str("wrapped_item_key"),
                &v.name,
            );
            assert_hex_eq(&s.overview, v.expected_str("overview"), &v.name);
            assert_hex_eq(&s.details, v.expected_str("details"), &v.name);
            let ik = unwrap_item_key(&vault_key(v), &c, &s.wrapped_item_key)?;
            let o = open_part(&ik, Part::Overview, &c, &s.overview)?;
            let d = open_part(&ik, Part::Details, &c, &s.details)?;
            assert_eq!(o.expose_secret(), ov.as_slice());
            assert_eq!(d.expose_secret(), de.as_slice());
        }
        other => panic!("{}: unknown op {other}", v.name),
    }
    Ok(())
}

#[test]
fn item_envelope_vectors() {
    let file = VectorFile::load("item-envelope");
    file.check_header("item-envelope", "crypto.md §4");
    let (mut pos, mut neg) = (0, 0);
    for v in &file.vectors {
        let result = run(v);
        match v.error.as_deref() {
            None => {
                result.unwrap_or_else(|e| panic!("{}: {e}", v.name));
                pos += 1;
            }
            Some(code) => {
                let e = result.expect_err(&v.name);
                assert_eq!(e.code(), code, "{}", v.name);
                neg += 1;
            }
        }
    }
    assert!(pos >= 10 && neg >= 20, "{pos} positive, {neg} negative");
}

#[test]
fn spec_negative_cases_are_present() {
    // crypto.md §13: swapped item_id, swapped part tag, bad padding, wrong revision.
    let file = VectorFile::load("item-envelope");
    for needle in [
        "swapped-item-id",
        "swapped-part-tag",
        "bad-padding",
        "wrong-revision",
    ] {
        assert!(
            file.negative().any(|v| v.name.contains(needle)),
            "missing {needle}"
        );
    }
}
