//! crypto.md §13: the client-relevant vector files of `pvault-core`, run against the core compiled for
//! `wasm32-unknown-unknown`, in Node and in a headless browser (`run-wasm-tests.sh`).
//!
//! Same files and the same checks as the core's native tests (`crates/pvault-core/tests/`), loaded with
//! `include_str!` (no file system in WASM): argon2id (with the 64 MiB derivations at the floor),
//! kdf-split, recovery-key, item-envelope, ed25519, mp-strength, totp, and the URL matching table.
//! Expected values come from RFCs and the independent generators under `tests/vectors/gen/`.
//!
//! wasm32 only: natively, the core's own tests cover the same files.

#![cfg(target_arch = "wasm32")]

#[path = "../../pvault-core/tests/common/mod.rs"]
mod common;

#[path = "vectors/matcher_table.rs"]
mod matcher_table;

use common::{Vector, VectorFile, assert_hex_eq};
use pvault_core::device::DeviceError;
use pvault_core::encoding::{AccountId, ItemId, VaultId};
use pvault_core::envelope::{
    EnvelopeError, ItemContext, ItemKey, Part, open_part, seal_item, seal_part, unwrap_item_key,
    wrap_item_key,
};
use pvault_core::kdf::server::{
    auth_hash, recovery_auth_hash, verify_auth_hash, verify_recovery_auth_hash,
};
use pvault_core::kdf::{
    AuthKey, KdfNotice, KdfParams, MasterKey, RecoveryKey, RecoveryWrapKey, RememberedKdf,
    check_prelogin, derive_auth_key_and_kek, derive_master_key, derive_master_key_unchecked,
    kit_self_test_with, normalize_mp,
};
use pvault_core::keys::{BundleRecoveryAd, UserKeyBundle, VaultKey};
use pvault_core::otp::{Digits, OtpAlgorithm, OtpSecret, Period, hotp, parse_otpauth_uri, totp};
use pvault_core::secret::{SecretArray, SecretBytes, SecretKey, SecretString};
use pvault_core::sig::{Ed25519PublicKey, Ed25519Seed};
use pvault_core::strength::{check_master_password, estimate_master_password};
use wasm_bindgen_test::wasm_bindgen_test;

macro_rules! vectors {
    ($stem:literal) => {
        VectorFile::parse(
            include_str!(concat!("../../pvault-core/tests/vectors/", $stem, ".json")),
            $stem,
        )
    };
}

fn account(v: &Vector, key: &str) -> AccountId {
    AccountId::from_bytes(v.input_array::<16>(key))
}

fn mp(v: &Vector) -> SecretString {
    SecretString::from_str_copy(v.input_str("mp"))
}

// --- argon2id.json (crypto.md §2.2, §2.3) ----------------------------------------------------------

fn rfc9106(v: &Vector) {
    use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
    let ad = v.input_hex("ad");
    let params = ParamsBuilder::new()
        .m_cost(v.input_u64("m_kib") as u32)
        .t_cost(v.input_u64("t") as u32)
        .p_cost(v.input_u64("p") as u32)
        .data(AssociatedData::new(&ad).unwrap())
        .output_len(32)
        .build()
        .unwrap();
    let secret = v.input_hex("secret");
    let a = Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0u8; 32];
    a.hash_password_into(&v.input_hex("password"), &v.input_hex("salt"), &mut out)
        .unwrap();
    assert_hex_eq(&out, v.expected_str("tag"), &v.name);
}

#[wasm_bindgen_test]
fn argon2id_vectors() {
    let file = vectors!("argon2id");
    file.check_header("argon2id", "crypto.md §2.2, §2.3");
    for v in &file.vectors {
        match v.input_str("op") {
            "rfc9106" => rfc9106(v),
            "encode" => {
                let p = KdfParams::new(
                    v.input_u64("m_kib") as u32,
                    v.input_u64("t") as u32,
                    v.input_array::<16>("salt"),
                );
                assert_hex_eq(&p.to_bytes(), v.expected_str("kdf_params"), &v.name);
            }
            // Tiny-m KATs (below the floor, so through the test-only unchecked path).
            "mk" => {
                let p = KdfParams::from_bytes(&v.input_hex("kdf_params")).unwrap();
                let mp = mp(v);
                assert_hex_eq(
                    normalize_mp(&mp).expose_secret(),
                    v.expected_str("nfc_utf8"),
                    &v.name,
                );
                let mk = derive_master_key_unchecked(&mp, &p).unwrap();
                assert_hex_eq(mk.expose_secret(), v.expected_str("mk"), &v.name);
            }
            // The §2.3 checks; the positive ones with `mk` run Argon2id at 64 MiB in WASM.
            "prelogin" => {
                let remembered = v.has_input("remembered_account_id").then(|| RememberedKdf {
                    account_id: account(v, "remembered_account_id"),
                    params: KdfParams::from_bytes(&v.input_hex("remembered_kdf_params")).unwrap(),
                });
                let result = check_prelogin(
                    &account(v, "account_id"),
                    &v.input_hex("kdf_params"),
                    remembered.as_ref(),
                );
                match v.error.as_deref() {
                    None => {
                        let checked = result.unwrap();
                        let notice = match checked.notice {
                            KdfNotice::FirstUse => "first_use",
                            KdfNotice::Unchanged => "unchanged",
                            KdfNotice::Changed => "changed",
                        };
                        assert_eq!(notice, v.expected_str("notice"), "{}", v.name);
                        if v.has_expected("mk") {
                            let mk = derive_master_key(&mp(v), &checked.params).unwrap();
                            assert_hex_eq(mk.expose_secret(), v.expected_str("mk"), &v.name);
                        }
                    }
                    Some(code) => assert_eq!(result.unwrap_err().code(), code, "{}", v.name),
                }
            }
            op => panic!("{}: unknown op {op}", v.name),
        }
    }
}

// --- kdf-split.json (crypto.md §2.4) ---------------------------------------------------------------

#[wasm_bindgen_test]
fn kdf_split_vectors() {
    let file = vectors!("kdf-split");
    file.check_header("kdf-split", "crypto.md §2.4");
    for v in &file.vectors {
        match v.input_str("op") {
            "split" => {
                let mk = MasterKey::from_secret(SecretArray::from_array(v.input_array("mk")));
                let (auth, kek) = mk.split(&account(v, "account_id"));
                assert_hex_eq(auth.expose_secret(), v.expected_str("auth_key"), &v.name);
                assert_hex_eq(kek.expose_secret(), v.expected_str("kek"), &v.name);
            }
            "derive" => {
                let checked =
                    check_prelogin(&account(v, "account_id"), &v.input_hex("kdf_params"), None)
                        .unwrap()
                        .params;
                let (auth, kek) = derive_auth_key_and_kek(&mp(v), &checked).unwrap();
                assert_hex_eq(auth.expose_secret(), v.expected_str("auth_key"), &v.name);
                assert_hex_eq(kek.expose_secret(), v.expected_str("kek"), &v.name);
            }
            "auth_hash" => {
                let key = AuthKey::from_secret(SecretArray::from_array(v.input_array("auth_key")));
                let mut rng = v.strict_rng();
                let phc = auth_hash(&key, &mut rng).unwrap();
                assert!(rng.is_exhausted(), "{}", v.name);
                assert_eq!(phc, v.expected_str("phc"), "{}", v.name);
                assert_eq!(verify_auth_hash(&key, &phc), Ok(()), "{}", v.name);
            }
            "verify" => {
                let key = AuthKey::from_secret(SecretArray::from_array(v.input_array("auth_key")));
                let err = verify_auth_hash(&key, v.input_str("phc")).unwrap_err();
                assert_eq!(Some(err.code()), v.error.as_deref(), "{}", v.name);
            }
            op => panic!("{}: unknown op {op}", v.name),
        }
    }
}

// --- recovery-key.json (crypto.md §7.1–§7.4) -------------------------------------------------------

/// The kit self-test's bundle check through the real opener (crypto.md §7.4 steps 2–3). The vectors
/// carry only `user_ed25519_pk`, so this uses `kit_self_test_with`; the core's unit tests cover
/// `kit_self_test` with both public keys.
fn open_bundle(v: &Vector, wrap: &RecoveryWrapKey, blob: &[u8]) -> Result<(), &'static str> {
    let ad = BundleRecoveryAd {
        account_id: account(v, "account_id"),
        user_key_epoch: v.input_u64("user_key_epoch") as u32,
        recovery_gen: v.input_u64("recovery_gen") as u32,
    };
    let bundle = UserKeyBundle::open_recovery(blob, wrap, &ad).map_err(|_| "open")?;
    if bundle.user_sign_kp().public_key().to_bytes() != v.input_array::<32>("user_ed25519_pk") {
        return Err("public key");
    }
    Ok(())
}

#[wasm_bindgen_test]
fn recovery_key_vectors() {
    let file = vectors!("recovery-key");
    file.check_header("recovery-key", "crypto.md §7.1–§7.4");
    for v in &file.vectors {
        match v.input_str("op") {
            "generate" => {
                let mut rng = v.strict_rng();
                let rk = RecoveryKey::generate(&mut rng).unwrap();
                assert_hex_eq(rk.expose_secret(), v.expected_str("recovery_key"), &v.name);
                let printed = rk.to_printed();
                assert_eq!(
                    printed.expose_secret(),
                    v.expected_str("printed"),
                    "{}",
                    v.name
                );
                assert_eq!(
                    rk.qr_payload().expose_secret(),
                    v.expected_str("qr_payload"),
                    "{}",
                    v.name
                );
                let id = account(v, "account_id");
                let rgen = v.input_u64("recovery_gen") as u32;
                assert_hex_eq(
                    rk.wrap_key(&id, rgen).expose_secret(),
                    v.expected_str("recovery_wrap_key"),
                    &v.name,
                );
                let auth = rk.auth_key(&id, rgen);
                assert_hex_eq(
                    auth.expose_secret(),
                    v.expected_str("recovery_auth_key"),
                    &v.name,
                );
                let phc = recovery_auth_hash(&auth, &mut rng).unwrap();
                assert!(rng.is_exhausted(), "{}", v.name);
                assert_eq!(phc, v.expected_str("recovery_auth_hash"), "{}", v.name);
                assert_eq!(verify_recovery_auth_hash(&auth, &phc), Ok(()), "{}", v.name);
            }
            "parse" => {
                let result = RecoveryKey::parse_printed(v.input_str("kit"));
                match v.error.as_deref() {
                    None => assert_hex_eq(
                        result.unwrap().expose_secret(),
                        v.expected_str("recovery_key"),
                        &v.name,
                    ),
                    Some(code) => assert_eq!(result.unwrap_err().code(), code, "{}", v.name),
                }
            }
            "self_test" => {
                let blob = v.input_hex("bundle_recovery");
                let committed = v
                    .has_input("bundle_recovery_hash")
                    .then(|| v.input_array::<32>("bundle_recovery_hash"));
                let result = kit_self_test_with(
                    v.input_str("kit"),
                    &account(v, "account_id"),
                    v.input_u64("recovery_gen") as u32,
                    &blob,
                    committed.as_ref(),
                    |wrap, b| open_bundle(v, wrap, b),
                );
                match v.error.as_deref() {
                    None => assert_eq!(result, Ok(()), "{}", v.name),
                    Some(code) => assert_eq!(result.unwrap_err().code(), code, "{}", v.name),
                }
            }
            op => panic!("{}: unknown op {op}", v.name),
        }
    }
}

// --- item-envelope.json (crypto.md §4) -------------------------------------------------------------

fn envelope(v: &Vector) -> Result<(), EnvelopeError> {
    let vault_key = || VaultKey::from_secret(SecretKey::from_array(v.input_array("vault_key")));
    let item_key = || ItemKey::from_secret(SecretKey::from_array(v.input_array("item_key")));
    let opt = |k: &str, d: u64| if v.has_input(k) { v.input_u64(k) } else { d };
    let c = ItemContext {
        vault_id: VaultId::from_bytes(v.input_array("vault_id")),
        item_id: ItemId::from_bytes(v.input_array("item_id")),
        item_type: opt("item_type", 1) as u16,
        revision: opt("revision", 1),
        vault_key_epoch: opt("vault_key_epoch", 0) as u32,
    };
    let part = || match v.input_str("part") {
        "overview" => Part::Overview,
        "details" => Part::Details,
        other => panic!("{}: unknown part {other}", v.name),
    };
    match v.input_str("op") {
        "wrap_item_key" => {
            let mut rng = v.strict_rng();
            let w = wrap_item_key(&vault_key(), &c, &item_key(), &mut rng)?;
            assert!(rng.is_exhausted(), "{}", v.name);
            assert_hex_eq(&w, v.expected_str("wrapped_item_key"), &v.name);
            assert!(unwrap_item_key(&vault_key(), &c, &w)? == item_key());
        }
        "unwrap_item_key" => {
            let k = unwrap_item_key(&vault_key(), &c, &v.input_hex("wrapped_item_key"))?;
            assert!(k == item_key(), "{}", v.name);
        }
        "seal_part" => {
            let mut rng = v.strict_rng();
            let blob = seal_part(&item_key(), part(), &c, &v.input_hex("payload"), &mut rng)?;
            assert!(rng.is_exhausted(), "{}", v.name);
            assert_hex_eq(&blob, v.expected_str("blob"), &v.name);
            let back = open_part(&item_key(), part(), &c, &blob)?;
            assert_eq!(back.expose_secret(), v.input_hex("payload").as_slice());
        }
        "open_part" => {
            let p = open_part(&item_key(), part(), &c, &v.input_hex("blob"))?;
            assert_hex_eq(p.expose_secret(), v.expected_str("payload"), &v.name);
        }
        "seal_item" => {
            let mut rng = v.strict_rng();
            let (ov, de) = (v.input_hex("overview"), v.input_hex("details"));
            let s = seal_item(&vault_key(), &c, &item_key(), &ov, &de, &mut rng)?;
            assert!(rng.is_exhausted(), "{}", v.name);
            assert_hex_eq(
                &s.wrapped_item_key,
                v.expected_str("wrapped_item_key"),
                &v.name,
            );
            assert_hex_eq(&s.overview, v.expected_str("overview"), &v.name);
            assert_hex_eq(&s.details, v.expected_str("details"), &v.name);
        }
        other => panic!("{}: unknown op {other}", v.name),
    }
    Ok(())
}

#[wasm_bindgen_test]
fn item_envelope_vectors() {
    let file = vectors!("item-envelope");
    file.check_header("item-envelope", "crypto.md §4");
    for v in &file.vectors {
        let result = envelope(v);
        match v.error.as_deref() {
            None => result.unwrap_or_else(|e| panic!("{}: {e}", v.name)),
            Some(code) => assert_eq!(result.expect_err(&v.name).code(), code, "{}", v.name),
        }
    }
}

// --- ed25519.json (RFC 8032 §7.1 + strict-verify negatives) ----------------------------------------

#[wasm_bindgen_test]
fn ed25519_vectors() {
    let file = vectors!("ed25519");
    file.check_header("ed25519", "crypto.md §13");
    let (mut rfc, mut neg) = (0, 0);
    for v in &file.vectors {
        match v.input_str("kind") {
            "sign" => {
                let s = Ed25519Seed::from_secret(SecretArray::from_array(
                    v.input_array::<32>("secret_key"),
                ));
                let msg = v.input_hex("message");
                let pk = s.public_key().unwrap();
                assert_hex_eq(&pk.to_bytes(), v.expected_str("public_key"), &v.name);
                let sig = s.sign(&msg);
                assert_hex_eq(&sig, v.expected_str("signature"), &v.name);
                pk.verify(&msg, &sig).unwrap();
                rfc += 1;
            }
            "verify" => {
                let msg = v.input_hex("message");
                let sig = v.input_array::<64>("signature");
                let result = Ed25519PublicKey::from_bytes(&v.input_array::<32>("public_key"))
                    .and_then(|pk| pk.verify(&msg, &sig));
                match v.error.as_deref() {
                    Some(code) => {
                        // The shared verifier's code, and the same code through the device module.
                        let e = result.unwrap_err();
                        assert_eq!(e.code(), code, "{}", v.name);
                        assert_eq!(DeviceError::from(e).code(), code, "{}", v.name);
                        neg += 1;
                    }
                    None => result.unwrap(),
                }
            }
            other => panic!("{}: unknown kind {other}", v.name),
        }
    }
    assert_eq!(rfc, 5, "all five RFC 8032 §7.1 vectors");
    assert!(neg >= 10);
}

// --- mp-strength.json (D33) ------------------------------------------------------------------------

#[wasm_bindgen_test]
fn mp_strength_vectors() {
    let file = vectors!("mp-strength");
    file.check_header("mp-strength", "crypto.md §2.5");
    for v in &file.vectors {
        let mp = mp(v);
        let s = estimate_master_password(&mp, &[]);
        let gate = check_master_password(&mp, &[]);
        match v.error.as_deref() {
            None => {
                assert!(s.is_accepted() && gate.is_ok(), "{}: {s:?}", v.name);
                assert_eq!(
                    s.diceware_words as u64,
                    v.expected_u64("diceware_words"),
                    "{}",
                    v.name
                );
                assert_eq!(s.method.as_str(), v.expected_str("method"), "{}", v.name);
            }
            Some(code) => {
                assert_eq!(s.refused.map(|r| r.code()), Some(code), "{}: {s:?}", v.name);
                assert_eq!(gate.unwrap_err().code(), code, "{}", v.name);
            }
        }
    }
}

// --- totp.json (RFC 4226 App. D, RFC 6238 App. B, otpauth://) --------------------------------------

#[wasm_bindgen_test]
fn totp_vectors() {
    let file = vectors!("totp");
    file.check_header("totp", "data-model.md §2");
    for v in &file.vectors {
        match v.input_str("op") {
            "hotp" | "totp" => {
                let secret =
                    OtpSecret::from_bytes(SecretBytes::from_slice(&v.input_hex("secret"))).unwrap();
                let a = OtpAlgorithm::from_name(v.input_str("algorithm")).unwrap();
                let d = Digits::new(v.input_u64("digits") as u8).unwrap();
                let code = if v.input_str("op") == "hotp" {
                    hotp(&secret, a, d, v.input_u64("counter"))
                } else {
                    let p = Period::new(v.input_u64("period") as u32).unwrap();
                    totp(&secret, a, d, p, v.input_u64("time"))
                };
                assert_eq!(code.expose_secret(), v.expected_str("code"), "{}", v.name);
            }
            "uri" => {
                let res = parse_otpauth_uri(v.input_str("uri"));
                match v.error.as_deref() {
                    Some(code) => assert_eq!(res.unwrap_err().code(), code, "{}", v.name),
                    None => {
                        let c = res.unwrap_or_else(|e| panic!("{}: {e}", v.name));
                        assert_hex_eq(c.secret.expose_secret(), v.expected_str("secret"), &v.name);
                        assert_eq!(
                            c.code(v.input_u64("time")).expose_secret(),
                            v.expected_str("code"),
                            "{}",
                            v.name
                        );
                    }
                }
            }
            other => panic!("{}: unknown op {other}", v.name),
        }
    }
}
