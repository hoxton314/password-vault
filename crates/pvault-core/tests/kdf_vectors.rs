//! Vectors for the `kdf` module (crypto.md §13): `argon2id.json`, `kdf-split.json`,
//! `recovery-key.json`. Expected values come from RFC 9106 §5.3 and `vectors/gen/kdf_vectors.py`
//! (argon2-cffi, `cryptography`, PyNaCl), never from this crate.

mod common;

use argon2::{Algorithm, Argon2, AssociatedData, Block, ParamsBuilder, Version};
use common::{Vector, VectorFile, assert_hex_eq};
use pvault_core::encoding::AccountId;
use pvault_core::kdf::server::{
    auth_hash, recovery_auth_hash, verify_auth_hash, verify_recovery_auth_hash,
};
use pvault_core::kdf::{
    AuthKey, KdfNotice, KdfParams, MasterKey, RecoveryKey, RecoveryKitError, RecoveryWrapKey,
    RememberedKdf, check_prelogin, derive_auth_key_and_kek, derive_master_key,
    derive_master_key_unchecked, kit_self_test_with, normalize_mp,
};
use pvault_core::keys::{BundleRecoveryAd, KeysError, UserKeyBundle};
use pvault_core::secret::{SecretArray, SecretString};

fn account(v: &Vector, key: &str) -> AccountId {
    AccountId::from_bytes(v.input_array::<16>(key))
}

fn mp(v: &Vector) -> SecretString {
    SecretString::from_str_copy(v.input_str("mp"))
}

fn notice_name(n: KdfNotice) -> &'static str {
    match n {
        KdfNotice::FirstUse => "first_use",
        KdfNotice::Unchanged => "unchanged",
        KdfNotice::Changed => "changed",
    }
}

// ---------------------------------------------------------------------------------------------------

/// RFC 9106 §5.3 through the same `argon2` entry point the module uses
/// (`hash_password_into_with_memory`), with the secret and associated data pvault itself doesn't use.
fn rfc9106(v: &Vector) {
    let secret = v.input_hex("secret");
    let ad = v.input_hex("ad");
    let params = ParamsBuilder::new()
        .m_cost(v.input_u64("m_kib") as u32)
        .t_cost(v.input_u64("t") as u32)
        .p_cost(v.input_u64("p") as u32)
        .data(AssociatedData::new(&ad).unwrap())
        .output_len(32)
        .build()
        .unwrap();
    let blocks = params.block_count();
    let a = Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut mem = vec![Block::default(); blocks];
    let mut out = [0u8; 32];
    a.hash_password_into_with_memory(
        &v.input_hex("password"),
        &v.input_hex("salt"),
        &mut out,
        &mut mem[..],
    )
    .unwrap();
    assert_hex_eq(&out, v.expected_str("tag"), &v.name);
}

#[test]
fn argon2id_vectors() {
    let file = VectorFile::load("argon2id");
    file.check_header("argon2id", "crypto.md §2.2, §2.3");
    let mut ran = 0;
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
                assert_eq!(KdfParams::from_bytes(&p.to_bytes()), Ok(p), "{}", v.name);
            }
            "mk" => {
                let p = KdfParams::from_bytes(&v.input_hex("kdf_params")).unwrap();
                assert_eq!(
                    p.check_bounds().unwrap_err().code(),
                    "kdf_below_floor",
                    "{}: KAT params must stay below the floor (production path refuses them)",
                    v.name
                );
                let mp = mp(v);
                assert_hex_eq(
                    normalize_mp(&mp).expose_secret(),
                    v.expected_str("nfc_utf8"),
                    &v.name,
                );
                let mk = derive_master_key_unchecked(&mp, &p).unwrap();
                assert_hex_eq(mk.expose_secret(), v.expected_str("mk"), &v.name);
            }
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
                        assert_eq!(
                            notice_name(checked.notice),
                            v.expected_str("notice"),
                            "{}",
                            v.name
                        );
                        if v.has_expected("mk") {
                            let mk = derive_master_key(&mp(v), &checked.params).unwrap();
                            assert_hex_eq(mk.expose_secret(), v.expected_str("mk"), &v.name);
                        }
                    }
                    // A failed check yields no `CheckedKdfParams`, and every derivation needs one:
                    // nothing was hashed and nothing can be.
                    Some(code) => assert_eq!(result.unwrap_err().code(), code, "{}", v.name),
                }
            }
            op => panic!("{}: unknown op {op}", v.name),
        }
        ran += 1;
    }
    assert_eq!(ran, file.vectors.len());
    assert!(file.negative().count() >= 15);
}

// ---------------------------------------------------------------------------------------------------

#[test]
fn kdf_split_vectors() {
    let file = VectorFile::load("kdf-split");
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
                let mk = derive_master_key(&mp(v), &checked).unwrap();
                assert_hex_eq(mk.expose_secret(), v.expected_str("mk"), &v.name);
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

// ---------------------------------------------------------------------------------------------------

/// The `bundle_recovery` check of crypto.md §7.4 steps 2–3 through the keys module: open the bundle
/// ([`UserKeyBundle::open_recovery`], which checks the AD and format byte), then compare the Ed25519
/// public key with the one the vector gives (the vectors carry only that key, so the full
/// `kdf::kit_self_test` with both public keys is covered by the unit tests).
fn open_bundle(v: &Vector, wrap: &RecoveryWrapKey, blob: &[u8]) -> Result<(), KeysError> {
    let ad = BundleRecoveryAd {
        account_id: account(v, "account_id"),
        user_key_epoch: v.input_u64("user_key_epoch") as u32,
        recovery_gen: v.input_u64("recovery_gen") as u32,
    };
    let bundle = UserKeyBundle::open_recovery(blob, wrap, &ad)?;
    if bundle.public_keys().sign.to_bytes() != v.input_array::<32>("user_ed25519_pk") {
        return Err(KeysError::PublicKeyMismatch);
    }
    Ok(())
}

#[test]
fn recovery_key_vectors() {
    let file = VectorFile::load("recovery-key");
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
                assert_eq!(
                    RecoveryKey::parse_printed(printed.expose_secret()).unwrap(),
                    rk,
                    "{}",
                    v.name
                );
                let id = account(v, "account_id");
                let rgen = v.input_u64("recovery_gen") as u32;
                let wrap = rk.wrap_key(&id, rgen);
                let auth = rk.auth_key(&id, rgen);
                assert_hex_eq(
                    wrap.expose_secret(),
                    v.expected_str("recovery_wrap_key"),
                    &v.name,
                );
                assert_hex_eq(
                    auth.expose_secret(),
                    v.expected_str("recovery_auth_key"),
                    &v.name,
                );
                let phc = recovery_auth_hash(&auth, &mut rng).unwrap();
                assert!(
                    rng.is_exhausted(),
                    "{}: rng draws: key, then server salt",
                    v.name
                );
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
                    Some(code) => {
                        let err = result.unwrap_err();
                        assert_eq!(err.code(), code, "{}", v.name);
                        let opt_u8 = |k: &str| v.input_json(k).as_u64().map(|g| g as u8);
                        match err {
                            RecoveryKitError::BadChecksum { group_hint } => {
                                assert_eq!(group_hint, opt_u8("hint_group"), "{}", v.name)
                            }
                            RecoveryKitError::InvalidCharacter { group } => {
                                assert_eq!(group, opt_u8("invalid_group"), "{}", v.name)
                            }
                            RecoveryKitError::WrongLength { symbols } => {
                                assert_eq!(symbols as u64, v.input_u64("symbols"), "{}", v.name)
                            }
                            RecoveryKitError::BadPrefix | RecoveryKitError::NonzeroPadding => {}
                        }
                    }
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
                    None => {
                        assert!(v.expected_bool("ok"));
                        assert_eq!(result, Ok(()), "{}", v.name);
                    }
                    Some(code) => assert_eq!(result.unwrap_err().code(), code, "{}", v.name),
                }
            }
            op => panic!("{}: unknown op {op}", v.name),
        }
    }
}
