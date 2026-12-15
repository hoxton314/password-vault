//! Vectors for the keys module: `bundle.json` (crypto.md §3.2) and `hpke.json` (§3.3, §13).
//!
//! `expected` values come from `tests/vectors/gen/keys_gen.py` (independent Python) and, for the KATs,
//! verbatim from the X-Wing draft and the HPKE-PQ reference vectors. Never from this crate.

mod common;

use common::{Vector, VectorFile, assert_hex_eq};
use hpke::kem::XWing;
use hpke::{Deserializable, Kem, OpModeR, Serializable};
use pvault_core::encoding::{AccountId, VaultId};
use pvault_core::kdf::{KdfParams, Kek, RecoveryWrapKey};
use pvault_core::keys::{
    BundleKekAd, BundleRecoveryAd, GRANT_AEAD_ID, GRANT_KDF_ID, GRANT_KEM_ID, GrantContext,
    KeysError, UserKemPublicKey, UserKeyBundle, UserKp, VaultKey, kat, open_vault_key_grant,
    seal_vault_key_grant,
};
use pvault_core::manifest::VerifiedGrant;
use pvault_core::rng::{FixedRng, SecureRng};
use pvault_core::secret::SecretArray;

fn secret32(v: &Vector, key: &str) -> SecretArray<32> {
    SecretArray::from_array(v.input_array::<32>(key))
}

fn u32_input(v: &Vector, key: &str) -> u32 {
    u32::try_from(v.input_u64(key)).expect("u32 input")
}

fn check_err<T>(v: &Vector, res: Result<T, KeysError>) {
    let want = v.error.as_deref().expect("negative vector");
    match res {
        Ok(_) => panic!("{}: expected error {want}, got Ok", v.name),
        Err(e) => assert_eq!(e.code(), want, "{}", v.name),
    }
}

// --- hpke.json --------------------------------------------------------------------------------------

#[test]
fn hpke_vectors() {
    let file = VectorFile::load("hpke");
    file.check_header("hpke", "crypto.md §3.3");
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for v in &file.vectors {
        let kind = v.input_str("kind").to_owned();
        match kind.as_str() {
            "xwing-draft" => xwing_draft(v),
            "hpke-kat" => hpke_kat(v),
            "grant" => grant(v),
            "grant-open" => grant_open_negative(v),
            "grant-seal" => grant_seal_negative(v),
            "recipient-pk" => recipient_pk(v),
            other => panic!("{}: unknown kind {other}", v.name),
        }
        *counts.entry(kind).or_default() += 1;
    }
    // Every group is present (a generator change can't silently drop one).
    assert_eq!(counts["xwing-draft"], 3);
    assert_eq!(counts["hpke-kat"], 1);
    assert!(counts["grant"] >= 3);
    assert!(counts["grant-open"] >= 20);
    assert!(counts["recipient-pk"] >= 10);
}

/// draft-connolly-cfrg-xwing-kem test vectors: key generation through our `UserKp`, and
/// encapsulation/decapsulation through the `hpke` X-Wing KEM our grants use.
fn xwing_draft(v: &Vector) {
    // X-Wing's decapsulation key is the seed itself (draft §5.2), so sk == seed.
    assert_eq!(v.input_str("seed"), v.expected_str("sk"), "{}", v.name);
    let kp = UserKp::from_seed(secret32(v, "seed"));
    assert_hex_eq(kp.public_key().as_bytes(), v.expected_str("pk"), &v.name);

    let pk = <XWing as Kem>::PublicKey::from_bytes(kp.public_key().as_bytes()).unwrap();
    let mut rng = FixedRng::strict([v.input_hex("eseed")]);
    let (ss, ct) = rng
        .with_crypto_rng(|c| XWing::encap_with_rng(&pk, None, c))
        .unwrap()
        .unwrap();
    assert!(rng.is_exhausted(), "{}", v.name);
    assert_hex_eq(&ct.to_bytes(), v.expected_str("ct"), &v.name);
    assert_hex_eq(&ss.0, v.expected_str("ss"), &v.name);

    let sk = <XWing as Kem>::PrivateKey::from_bytes(&v.input_hex("seed")).unwrap();
    let ct = <XWing as Kem>::EncappedKey::from_bytes(&v.expected_hex("ct")).unwrap();
    let ss = XWing::decap(&sk, None, &ct).unwrap();
    assert_hex_eq(&ss.0, v.expected_str("ss"), &v.name);
}

/// HPKE-PQ reference vector for exactly our suite. Pins the KEM id (OPEN-4) and runs seal/open through
/// the same code path as the grants; the remaining encryptions and exports go through `hpke` directly.
fn hpke_kat(v: &Vector) {
    assert_eq!(v.input_u64("kem_id"), u64::from(GRANT_KEM_ID), "KEM id");
    assert_eq!(v.input_u64("kdf_id"), u64::from(GRANT_KDF_ID), "KDF id");
    assert_eq!(v.input_u64("aead_id"), u64::from(GRANT_AEAD_ID), "AEAD id");
    assert_eq!(v.input_u64("mode"), 0, "base mode");
    assert_eq!(<XWing as Kem>::KEM_ID, 0x647a);
    let mut suite_id = b"HPKE".to_vec();
    for id in [GRANT_KEM_ID, GRANT_KDF_ID, GRANT_AEAD_ID] {
        suite_id.extend(id.to_be_bytes());
    }
    assert_hex_eq(&suite_id, v.expected_str("suite_id"), &v.name);

    // DeriveKeyPair(ikmR) as `hpke` implements it (HPKE-PQ LabeledDerive). We never use DeriveKeyPair
    // (our seed *is* the X-Wing private key), but the KAT pins the crate's behaviour.
    let (sk_d, pk_d) = XWing::derive_keypair(&v.input_hex("ikmR"));
    assert_hex_eq(&sk_d.to_bytes(), v.input_str("skRm"), &v.name);
    assert_hex_eq(&pk_d.to_bytes(), v.input_str("pkRm"), &v.name);

    let kp = UserKp::from_seed(secret32(v, "skRm"));
    assert_hex_eq(kp.public_key().as_bytes(), v.input_str("pkRm"), &v.name);

    let info = v.input_hex("info");
    let encs = v.input_json("encryptions").as_array().unwrap();
    let hexf = |e: &serde_json::Value, k: &str| hex::decode(e[k].as_str().unwrap()).unwrap();
    let (aad0, pt0) = (hexf(&encs[0], "aad"), hexf(&encs[0], "pt"));

    let mut rng = FixedRng::strict([v.input_hex("ikmE")]);
    let (enc, ct) = kat::hpke_seal(kp.public_key(), &info, &aad0, &pt0, &mut rng).unwrap();
    assert!(rng.is_exhausted());
    assert_hex_eq(&enc, v.expected_str("enc"), &v.name);
    assert_hex_eq(&ct, encs[0]["ct"].as_str().unwrap(), &v.name);
    let pt = kat::hpke_open(&kp, &enc, &info, &aad0, &ct).unwrap();
    assert_eq!(pt.expose_secret(), &pt0[..]);

    // The whole context: every sequence number and the exporter.
    let sk = <XWing as Kem>::PrivateKey::from_bytes(&v.input_hex("skRm")).unwrap();
    let encapped = <XWing as Kem>::EncappedKey::from_bytes(&enc).unwrap();
    let mut ctx =
        hpke::setup_receiver::<hpke::aead::ChaCha20Poly1305, hpke::kdf::HkdfSha256, XWing>(
            &OpModeR::Base,
            &sk,
            &encapped,
            &info,
        )
        .unwrap();
    assert_eq!(encs.len(), 10);
    for e in encs {
        let pt = ctx.open(&hexf(e, "ct"), &hexf(e, "aad")).unwrap();
        assert_eq!(pt, hexf(e, "pt"));
    }
    let exports = v.input_json("exports").as_array().unwrap();
    assert_eq!(exports.len(), 5);
    for x in exports {
        let mut out = vec![0u8; usize::try_from(x["L"].as_u64().unwrap()).unwrap()];
        ctx.export(&hexf(x, "exporter_context"), &mut out).unwrap();
        assert_eq!(out, hexf(x, "exported_value"));
    }
}

fn grant_ctx(v: &Vector) -> GrantContext {
    GrantContext {
        vault_id: VaultId::from_bytes(v.input_array("vault_id")),
        recipient_account_id: AccountId::from_bytes(v.input_array("recipient_account_id")),
        vault_key_epoch: u32_input(v, "vault_key_epoch"),
    }
}

fn grant(v: &Vector) {
    let kp = UserKp::from_seed(secret32(v, "recipient_seed"));
    assert_hex_eq(
        kp.public_key().as_bytes(),
        v.expected_str("recipient_pk"),
        &v.name,
    );
    let ctx = grant_ctx(v);
    assert_hex_eq(&ctx.info(), v.expected_str("info"), &v.name);
    let vk = VaultKey::from_secret(secret32(v, "vault_key"));

    let mut rng = v.strict_rng();
    let g = seal_vault_key_grant(&vk, kp.public_key(), &ctx, &mut rng).unwrap();
    assert!(rng.is_exhausted(), "{}: unused rng bytes", v.name);
    assert_hex_eq(g.as_bytes(), v.expected_str("grant"), &v.name);
    assert_hex_eq(&g.hash(), v.expected_str("grant_hash"), &v.name);

    // Open the generator's grant bytes (not ours) with the generator's hash.
    let opened = open_vault_key_grant(
        &v.expected_hex("grant"),
        &verified(&ctx, v.expected_array("grant_hash")),
        &kp,
        &ctx,
    )
    .unwrap();
    assert_eq!(opened, vk, "{}", v.name);
}

/// The verified manifest entry the grant is opened against (test-vectors constructor): the context's
/// vault and epoch unless the vector overrides them with `verified_vault_id` /
/// `verified_vault_key_epoch`.
fn verified(ctx: &GrantContext, grant_hash: [u8; 32]) -> VerifiedGrant {
    VerifiedGrant::for_test_vectors(ctx.vault_id, ctx.vault_key_epoch, grant_hash)
}

fn grant_open_negative(v: &Vector) {
    let kp = UserKp::from_seed(secret32(v, "recipient_seed"));
    let ctx = grant_ctx(v);
    let entry = VerifiedGrant::for_test_vectors(
        if v.has_input("verified_vault_id") {
            VaultId::from_bytes(v.input_array("verified_vault_id"))
        } else {
            ctx.vault_id
        },
        if v.has_input("verified_vault_key_epoch") {
            u32_input(v, "verified_vault_key_epoch")
        } else {
            ctx.vault_key_epoch
        },
        v.input_array("grant_hash"),
    );
    let res = open_vault_key_grant(&v.input_hex("grant"), &entry, &kp, &ctx);
    check_err(v, res);
}

fn grant_seal_negative(v: &Vector) {
    let kp = UserKp::from_seed(secret32(v, "recipient_seed"));
    let vk = VaultKey::from_secret(secret32(v, "vault_key"));
    let mut rng = v.strict_rng();
    let res = seal_vault_key_grant(&vk, kp.public_key(), &grant_ctx(v), &mut rng);
    check_err(v, res);
}

fn recipient_pk(v: &Vector) {
    let res = UserKemPublicKey::from_bytes(&v.input_hex("public_key"));
    match &v.error {
        None => assert_hex_eq(
            res.unwrap().as_bytes(),
            v.expected_str("public_key"),
            &v.name,
        ),
        Some(_) => check_err(v, res),
    }
}

// --- bundle.json ------------------------------------------------------------------------------------

fn kek_ad(v: &Vector) -> BundleKekAd {
    BundleKekAd {
        account_id: AccountId::from_bytes(v.input_array("account_id")),
        user_key_epoch: u32_input(v, "user_key_epoch"),
        kdf_params: KdfParams::from_bytes(&v.input_hex("kdf_params")).unwrap(),
    }
}

fn recovery_ad(v: &Vector) -> BundleRecoveryAd {
    BundleRecoveryAd {
        account_id: AccountId::from_bytes(v.input_array("account_id")),
        user_key_epoch: u32_input(v, "user_key_epoch"),
        recovery_gen: u32_input(v, "recovery_gen"),
    }
}

fn bundle_from_inputs(v: &Vector) -> UserKeyBundle {
    UserKeyBundle::from_seeds(secret32(v, "xwing_seed"), secret32(v, "ed25519_seed"))
}

fn check_bundle(v: &Vector, b: &UserKeyBundle) {
    assert_hex_eq(
        b.to_plaintext().expose_secret(),
        v.expected_str("plaintext"),
        &v.name,
    );
    let pubs = b.public_keys();
    assert_hex_eq(pubs.kem.as_bytes(), v.expected_str("xwing_pk"), &v.name);
    assert_hex_eq(&pubs.sign.to_bytes(), v.expected_str("ed25519_pk"), &v.name);
    pubs.check_matches(&v.expected_hex("xwing_pk"), &v.expected_hex("ed25519_pk"))
        .unwrap();
}

#[test]
fn bundle_vectors() {
    let file = VectorFile::load("bundle");
    file.check_header("bundle", "crypto.md §3.2");
    let (mut pos, mut neg) = (0, 0);
    for v in &file.vectors {
        match v.input_str("kind") {
            "generate-kek" => {
                let mut rng = v.strict_rng();
                let b = UserKeyBundle::generate(&mut rng).unwrap();
                // Draw order: plaintext = fmt ‖ first draw (X-Wing seed) ‖ second (Ed25519 seed).
                let pt = b.to_plaintext();
                assert_hex_eq(
                    &pt.expose_secret()[1..33],
                    v.expected_str("xwing_seed"),
                    &v.name,
                );
                assert_hex_eq(
                    &pt.expose_secret()[33..],
                    v.expected_str("ed25519_seed"),
                    &v.name,
                );
                check_bundle(v, &b);
                let kek = Kek::from_secret(secret32(v, "kek"));
                let ad = kek_ad(v);
                assert_hex_eq(&ad.encode().unwrap(), v.expected_str("ad"), &v.name);
                let blob = b.seal_kek(&kek, &ad, &mut rng).unwrap();
                assert!(rng.is_exhausted(), "{}: unused rng bytes", v.name);
                assert_hex_eq(&blob, v.expected_str("blob"), &v.name);
                // Open the generator's blob.
                let back = UserKeyBundle::open_kek(&v.expected_hex("blob"), &kek, &ad).unwrap();
                check_bundle(v, &back);
            }
            "seal-recovery" => {
                let b = bundle_from_inputs(v);
                let rwk = RecoveryWrapKey::from_secret(secret32(v, "recovery_wrap_key"));
                let ad = recovery_ad(v);
                let mut rng = v.strict_rng();
                let res = b.seal_recovery(&rwk, &ad, &mut rng);
                if v.error.is_some() {
                    check_err(v, res);
                    continue;
                }
                check_bundle(v, &b);
                assert_hex_eq(&ad.encode().unwrap(), v.expected_str("ad"), &v.name);
                assert_hex_eq(&res.unwrap(), v.expected_str("blob"), &v.name);
                assert!(rng.is_exhausted(), "{}: unused rng bytes", v.name);
                let back =
                    UserKeyBundle::open_recovery(&v.expected_hex("blob"), &rwk, &ad).unwrap();
                check_bundle(v, &back);
            }
            "seal-kek" => {
                let b = bundle_from_inputs(v);
                let mut rng = FixedRng::strict([vec![0u8; 24]]);
                check_err(
                    v,
                    b.seal_kek(&Kek::from_secret(secret32(v, "kek")), &kek_ad(v), &mut rng),
                );
                assert!(!rng.is_exhausted(), "{}: refused before drawing", v.name);
            }
            "open-kek" => check_err(
                v,
                UserKeyBundle::open_kek(
                    &v.input_hex("blob"),
                    &Kek::from_secret(secret32(v, "kek")),
                    &kek_ad(v),
                ),
            ),
            "open-recovery" => check_err(
                v,
                UserKeyBundle::open_recovery(
                    &v.input_hex("blob"),
                    &RecoveryWrapKey::from_secret(secret32(v, "recovery_wrap_key")),
                    &recovery_ad(v),
                ),
            ),
            other => panic!("{}: unknown kind {other}", v.name),
        }
        if v.error.is_some() {
            neg += 1;
        } else {
            pos += 1;
        }
    }
    assert!(pos >= 4 && neg >= 15, "pos {pos} neg {neg}");
}

// --- properties not covered by a vector file --------------------------------------------------------

#[test]
fn bundle_copies_are_domain_separated() {
    // The same key bytes under both ADs: a bundle_kek never opens as bundle_recovery and vice versa.
    let b = UserKeyBundle::from_seeds(
        SecretArray::from_array([1; 32]),
        SecretArray::from_array([2; 32]),
    );
    // The same 32 key bytes in both roles.
    let kek = Kek::from_secret(SecretArray::from_array([3; 32]));
    let rwk = RecoveryWrapKey::from_secret(SecretArray::from_array([3; 32]));
    let account_id = AccountId::from_bytes([4; 16]);
    let kad = BundleKekAd {
        account_id,
        user_key_epoch: 1,
        kdf_params: KdfParams::new(65_536, 3, [5; 16]),
    };
    let rad = BundleRecoveryAd {
        account_id,
        user_key_epoch: 1,
        recovery_gen: 1,
    };
    let mut rng = FixedRng::strict([vec![6u8; 24], vec![7u8; 24]]);
    let kb = b.seal_kek(&kek, &kad, &mut rng).unwrap();
    let rb = b.seal_recovery(&rwk, &rad, &mut rng).unwrap();
    assert_eq!(
        UserKeyBundle::open_recovery(&kb, &rwk, &rad).unwrap_err(),
        KeysError::BundleOpenFailed
    );
    assert_eq!(
        UserKeyBundle::open_kek(&rb, &kek, &kad).unwrap_err(),
        KeysError::BundleOpenFailed
    );
}

#[test]
fn grant_to_one_member_does_not_open_for_another_context() {
    let kp = UserKp::from_seed(SecretArray::from_array([8; 32]));
    let vk = VaultKey::from_secret(SecretArray::from_array([9; 32]));
    let ctx = GrantContext {
        vault_id: VaultId::from_bytes([1; 16]),
        recipient_account_id: AccountId::from_bytes([2; 16]),
        vault_key_epoch: 3,
    };
    let mut rng = FixedRng::strict([vec![0x33u8; 64]]);
    let g = seal_vault_key_grant(&vk, kp.public_key(), &ctx, &mut rng).unwrap();
    let swapped = GrantContext {
        vault_id: ctx.recipient_account_id.as_bytes().to_owned().into(),
        recipient_account_id: ctx.vault_id.as_bytes().to_owned().into(),
        ..ctx
    };
    // A manifest entry for the swapped vault: the HPKE info binding is what refuses it.
    assert_eq!(
        open_vault_key_grant(g.as_bytes(), &verified(&swapped, g.hash()), &kp, &swapped)
            .unwrap_err(),
        KeysError::GrantOpenFailed
    );
    // The context must match the verified entry it is opened against.
    assert_eq!(
        open_vault_key_grant(g.as_bytes(), &verified(&ctx, g.hash()), &kp, &swapped).unwrap_err(),
        KeysError::GrantContextMismatch
    );
    assert_eq!(
        open_vault_key_grant(g.as_bytes(), &verified(&ctx, g.hash()), &kp, &ctx).unwrap(),
        vk
    );
}
