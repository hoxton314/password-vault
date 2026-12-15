//! `paste.json` (crypto.md §23, §13). Expected values come from `tests/vectors/gen/paste_gen.py`
//! (X-Wing/HPKE, XChaCha20-Poly1305, STREAM and Ed25519 written over independent Python libraries),
//! never from this crate.

mod common;

use common::{Vector, VectorFile, assert_hex_eq};
use pvault_core::attachment::{AttachmentContext, AttachmentKey, decrypt_attachment};
use pvault_core::encoding::{AccountId, AttachmentId, DeviceId, ItemId, VaultId};
use pvault_core::keys::{UserKp, UserSignKp};
use pvault_core::manifest::VerifierState;
use pvault_core::model::Extra;
use pvault_core::paste::{
    FileKey, PasteAd, PasteContent, PasteFile, PasteFileContext, PasteId, PasteRootContext,
    PasteRootGrant, PasteRootKey, decode_paste_body, decrypt_paste_file, encode_paste_body,
    encrypt_paste_file, open_paste, open_paste_record, open_paste_root, paste_file_ad,
    seal_paste_record, seal_paste_root, verify_paste_root,
};
use pvault_core::secret::{SecretArray, SecretKey};

fn file() -> VectorFile {
    let f = VectorFile::load("paste");
    f.check_header("paste", "crypto.md §23");
    f
}

fn op(v: &Vector) -> &str {
    v.input_str("op")
}

fn account(v: &Vector) -> AccountId {
    AccountId::from_bytes(v.input_array("account_id"))
}

fn verifier(v: &Vector) -> VerifierState {
    let j = v.input_json("verifier");
    let acct: [u8; 16] = hex::decode(j["account_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let mut s = VerifierState::new(AccountId::from_bytes(acct));
    s.current_epoch = j["current_epoch"].as_u64().map(|e| e as u32);
    for (e, k) in j["epoch_keys"].as_object().unwrap() {
        let k: [u8; 32] = hex::decode(k.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        s.epoch_keys.insert(e.parse().unwrap(), k);
    }
    s
}

fn owner(v: &Vector) -> UserKp {
    UserKp::from_seed(SecretArray::from_array(v.input_array("recipient_seed")))
}

fn root_key(v: &Vector) -> PasteRootKey {
    PasteRootKey::from_secret(SecretKey::from_array(v.input_array("root_key")))
}

fn ad(v: &Vector) -> PasteAd {
    let target = v.input_json("target_device_id");
    PasteAd {
        account_id: account(v),
        paste_id: PasteId::from_bytes(v.input_array("paste_id")),
        paste_root_epoch: v.input_u64("paste_root_epoch") as u32,
        sender_device_id: DeviceId::from_bytes(v.input_array("sender_device_id")),
        client_created_at: v.input_u64("client_created_at"),
        flags: v.input_u64("flags") as u8,
        target_device_id: (!target.is_null())
            .then(|| DeviceId::from_bytes(v.input_array("target_device_id"))),
    }
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

#[test]
fn root_seal_verify_open() {
    let f = file();
    let mut n = 0;
    for v in f.positive().filter(|v| op(v) == "root_seal") {
        n += 1;
        let ctx = PasteRootContext {
            account_id: account(v),
            user_key_epoch: v.input_u64("user_key_epoch") as u32,
            paste_root_epoch: v.input_u64("paste_root_epoch") as u32,
        };
        assert_hex_eq(&ctx.info(), v.expected_str("info"), &v.name);
        let kp = owner(v);
        let signer = UserSignKp::from_seed(SecretArray::from_array(v.input_array("sign_seed")));
        assert_hex_eq(
            &signer.public_key().to_bytes(),
            v.expected_str("sign_pk"),
            &v.name,
        );
        let mut rng = v.strict_rng();
        let g = seal_paste_root(&root_key(v), &ctx, kp.public_key(), &signer, &mut rng).unwrap();
        assert!(rng.is_exhausted(), "{}", v.name);
        assert_hex_eq(g.grant(), v.expected_str("grant"), &v.name);
        assert_hex_eq(&g.grant_hash(), v.expected_str("grant_hash"), &v.name);
        assert_hex_eq(
            &ctx.sig_message(&g.grant_hash()),
            v.expected_str("sig_message"),
            &v.name,
        );
        assert_hex_eq(g.sig(), v.expected_str("sig"), &v.name);
        let verified = verify_paste_root(&g, &account(v), &verifier(v)).unwrap();
        assert!(verified.is_current());
        let back = open_paste_root(&verified, &kp).unwrap();
        assert_eq!(back, root_key(v), "{}", v.name);
    }
    assert_eq!(n, 2);
}

#[test]
fn root_negative_cases() {
    let f = file();
    let mut n = 0;
    for v in f.negative().filter(|v| op(v) == "root_open") {
        n += 1;
        let res = PasteRootGrant::from_parts(
            v.input_u64("user_key_epoch") as u32,
            v.input_u64("paste_root_epoch") as u32,
            &v.input_hex("grant"),
            &v.input_hex("sig"),
        )
        .and_then(|g| verify_paste_root(&g, &account(v), &verifier(v)))
        .and_then(|r| open_paste_root(&r, &owner(v)));
        let e = res.err().unwrap_or_else(|| panic!("{}: opened", v.name));
        assert_eq!(Some(e.code()), v.error.as_deref(), "{}", v.name);
    }
    assert!(n >= 13, "{n}");
}

#[test]
fn record_seal_open() {
    let f = file();
    let mut n = 0;
    for v in f.positive().filter(|v| op(v) == "record_seal") {
        n += 1;
        let a = ad(v);
        assert_hex_eq(&a.key_wrap_ad(), v.expected_str("key_wrap_ad"), &v.name);
        assert_hex_eq(&a.body_ad(), v.expected_str("body_ad"), &v.name);
        let payload = v.input_hex("payload");
        let mut rng = v.strict_rng();
        let record = seal_paste_record(&root_key(v), &a, &payload, &mut rng).unwrap();
        assert!(rng.is_exhausted(), "{}", v.name);
        assert_hex_eq(&record, v.expected_str("record"), &v.name);
        let back = open_paste_record(&root_key(v), &a, &record).unwrap();
        assert_eq!(back.expose_secret(), payload.as_slice());
        // The core's encoder writes the same bytes as the generator (field order of §18.1).
        let body = open_paste(&root_key(v), &a, &record, v.input_bool("has_blob")).unwrap();
        assert_eq!(
            encode_paste_body(&body).unwrap().expose_secret(),
            payload.as_slice(),
            "{}",
            v.name
        );
        assert_eq!(
            body.secret,
            a.one_time(),
            "{}: fixture marks one-time pastes secret",
            v.name
        );
    }
    assert_eq!(n, 4);
}

#[test]
fn record_negative_cases() {
    let f = file();
    let mut n = 0;
    for v in f.negative().filter(|v| op(v) == "record_open") {
        n += 1;
        let e = open_paste(
            &root_key(v),
            &ad(v),
            &v.input_hex("record"),
            v.input_bool("has_blob"),
        )
        .err()
        .unwrap_or_else(|| panic!("{}: opened", v.name));
        assert_eq!(Some(e.code()), v.error.as_deref(), "{}", v.name);
    }
    assert!(n >= 17, "{n}");
}

#[test]
fn file_stream() {
    let f = file();
    let mut n = 0;
    for v in f.positive().filter(|v| op(v) == "file_encrypt") {
        n += 1;
        let ctx = PasteFileContext {
            account_id: account(v),
            paste_id: PasteId::from_bytes(v.input_array("paste_id")),
        };
        assert_hex_eq(&paste_file_ad(&ctx), v.expected_str("ad"), &v.name);
        let key = FileKey::from_secret(SecretKey::from_array(v.input_array("key")));
        let len = v.input_u64("plaintext_len") as usize;
        let pt = pattern(len);
        let mut rng = v.strict_rng();
        let (blob, summary) = encrypt_paste_file(&key, &ctx, &pt, &mut rng).unwrap();
        assert!(rng.is_exhausted());
        assert_eq!(blob.len() as u64, v.expected_u64("blob_len"), "{}", v.name);
        assert_hex_eq(&summary.blob_hash, v.expected_str("blob_hash"), &v.name);
        if v.has_expected("blob") {
            assert_hex_eq(&blob, v.expected_str("blob"), &v.name);
        }
        let meta = PasteFile {
            name: "f".into(),
            mime: "application/octet-stream".into(),
            size: len as u64,
            chunk_size: 65_536,
            blob_hash: summary.blob_hash,
            key: key.clone_secret(),
            width: None,
            height: None,
            extra: Extra::default(),
        };
        assert_eq!(
            decrypt_paste_file(&ctx, &meta, &blob)
                .unwrap()
                .expose_secret(),
            pt.as_slice()
        );
        // Another paste id, a wrong hash or a wrong size never releases plaintext.
        let other = PasteFileContext {
            paste_id: PasteId::from_bytes([0xee; 16]),
            ..ctx
        };
        assert_eq!(
            decrypt_paste_file(&other, &meta, &blob).unwrap_err().code(),
            "decrypt_failed"
        );
        let bad_hash = PasteFile {
            blob_hash: [0; 32],
            key: key.clone_secret(),
            name: String::new(),
            mime: String::new(),
            extra: Extra::default(),
            ..meta
        };
        assert_eq!(
            decrypt_paste_file(&ctx, &bad_hash, &blob)
                .unwrap_err()
                .code(),
            "blob_hash_mismatch"
        );
        let bad_size = PasteFile {
            size: len as u64 + 1,
            blob_hash: summary.blob_hash,
            ..bad_hash
        };
        assert_eq!(
            decrypt_paste_file(&ctx, &bad_size, &blob)
                .unwrap_err()
                .code(),
            "size_mismatch"
        );
        // A paste blob never opens as an attachment (different AD tag).
        let actx = AttachmentContext {
            vault_id: VaultId::from_bytes([1; 16]),
            item_id: ItemId::from_bytes(*ctx.account_id.as_bytes()),
            attachment_id: AttachmentId::from_bytes(*ctx.paste_id.as_bytes()),
        };
        let akey = AttachmentKey::from_secret(SecretKey::from_array(v.input_array("key")));
        assert!(decrypt_attachment(&akey, &actx, 65_536, &blob, &summary.blob_hash).is_err());
    }
    assert_eq!(n, 4);
}

#[test]
fn match_tags() {
    let f = file();
    let mut n = 0;
    for v in f.positive().filter(|v| op(v) == "match_tag") {
        n += 1;
        let key = SecretKey::from_array(v.input_array("match_key"));
        let got = pvault_core::paste::matching::kat::entry_tag(
            &key,
            v.input_str("value"),
            v.input_bool("card_number"),
        );
        let want = v.expected_json("normalised");
        match got {
            None => assert!(want.is_null(), "{}", v.name),
            Some((norm, tag)) => {
                assert_eq!(Some(norm.as_str()), want.as_str(), "{}", v.name);
                assert_hex_eq(&tag, v.expected_str("tag"), &v.name);
            }
        }
    }
    assert_eq!(n, 6);
}

#[test]
fn body_in_vectors_decodes() {
    // The file-body record's payload decodes to the fields the generator wrote.
    let f = file();
    let v = f
        .vectors
        .iter()
        .find(|v| v.name == "record/file-body")
        .unwrap();
    let body = decode_paste_body(&v.input_hex("payload")).unwrap();
    let PasteContent::File(file) = &body.content else {
        panic!("not a file body")
    };
    assert_eq!(
        (file.name.as_str(), file.mime.as_str()),
        ("synthetic.png", "image/png")
    );
    assert_eq!(
        (file.size, file.chunk_size, file.width, file.height),
        (70_000, 65_536, Some(64), Some(48))
    );
    assert!(!body.secret);
}
