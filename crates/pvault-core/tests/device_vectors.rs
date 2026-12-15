//! Vector tests for the device module (crypto.md §13): `ed25519.json`, `device.json`,
//! `web-bundle.json`. Expected values come from RFC 8032 §7.1 and the independent Python generator in
//! `tests/vectors/gen/device_vectors.py`, never from this crate.

mod common;

use common::{Vector, VectorFile, assert_hex_eq};
use pvault_core::device::web_bundle::{BundleFile, BundleHeader, WebBundleManifest};
use pvault_core::device::{
    DeviceError, DeviceKeyChangeMessage, DeviceLoginMessage, DeviceOpMessage, DevicePublicKey,
    LocalUnlockContext, LocalWrapKey, OpCode, OpTarget, Purpose, SignAlg, StoredLocalUnlock,
    boot_marker, encode_stored_local_unlock, local_unlock_ad, seal_local_unlock, unwrap_device_key,
    wrap_device_key,
};
use pvault_core::encoding::{AccountId, DeviceId};
use pvault_core::kdf::{AuthKey, KdfParams, Kek};
use pvault_core::secret::SecretArray;
use pvault_core::sig::{Ed25519PublicKey, Ed25519Seed};
use serde_json::Value;

fn kind(v: &Vector) -> &str {
    v.input_str("kind")
}

fn secret(v: &Vector, key: &str) -> SecretArray<32> {
    SecretArray::from_array(v.input_array::<32>(key))
}

fn seed(v: &Vector, key: &str) -> Ed25519Seed {
    Ed25519Seed::from_secret(secret(v, key))
}

fn account(v: &Vector) -> AccountId {
    AccountId::from_bytes(v.input_array("account_id"))
}

fn device(v: &Vector) -> DeviceId {
    DeviceId::from_bytes(v.input_array("device_id"))
}

fn sign_alg(v: &Vector, key: &str) -> SignAlg {
    SignAlg::from_code(u8::try_from(v.input_u64(key)).unwrap()).unwrap()
}

fn check_error<T: core::fmt::Debug>(v: &Vector, result: Result<T, DeviceError>) {
    let code = v.error.as_deref().unwrap();
    match result {
        Ok(t) => panic!("{}: expected error {code}, got Ok({t:?})", v.name),
        Err(e) => assert_eq!(e.code(), code, "{}: got {e:?}", v.name),
    }
}

// ---------------------------------------------------------------------------------------------------

#[test]
fn ed25519_vectors() {
    let file = VectorFile::load("ed25519");
    file.check_header("ed25519", "crypto.md §13");
    let (mut rfc, mut neg) = (0, 0);
    for v in &file.vectors {
        match kind(v) {
            "sign" => {
                let s = seed(v, "secret_key");
                let msg = v.input_hex("message");
                let pk = s.public_key().unwrap();
                assert_hex_eq(&pk.to_bytes(), v.expected_str("public_key"), &v.name);
                let sig = s.sign(&msg);
                assert_hex_eq(&sig, v.expected_str("signature"), &v.name);
                pk.verify(&msg, &sig).unwrap();
                rfc += 1;
            }
            "verify" => {
                let pk_bytes = v.input_array::<32>("public_key");
                let msg = v.input_hex("message");
                let sig = v.input_array::<64>("signature");
                let result =
                    Ed25519PublicKey::from_bytes(&pk_bytes).and_then(|pk| pk.verify(&msg, &sig));
                // Shows what each negative case is about: does ed25519-dalek's lax `verify` (no
                // small-order checks) accept it?
                let lax = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes).is_ok_and(|k| {
                    ed25519_dalek::Verifier::verify(
                        &k,
                        &msg,
                        &ed25519_dalek::Signature::from_bytes(&sig),
                    )
                    .is_ok()
                });
                assert_eq!(lax, v.input_bool("lax_accepts"), "{}: lax verify", v.name);
                if let Some(code) = v.error.as_deref() {
                    // The shared verifier's own code, and the same code through the device module.
                    assert_eq!(result.unwrap_err().code(), code, "{}", v.name);
                    check_error(v, result.map_err(DeviceError::from));
                    neg += 1;
                } else {
                    result.unwrap();
                    assert!(v.expected_bool("valid"));
                }
            }
            other => panic!("{}: unknown kind {other}", v.name),
        }
    }
    assert_eq!(rfc, 5, "all five RFC 8032 §7.1 vectors");
    assert!(neg >= 10);
}

// ---------------------------------------------------------------------------------------------------

fn purpose(v: &Vector) -> Purpose {
    Purpose::from_name(v.input_str("purpose")).unwrap()
}

fn auth_key(v: &Vector) -> Option<AuthKey> {
    v.has_input("auth_key")
        .then(|| AuthKey::from_secret(secret(v, "auth_key")))
}

fn kek(v: &Vector) -> Kek {
    Kek::from_secret(secret(v, "kek"))
}

fn login_message(v: &Vector, alg: SignAlg) -> Result<DeviceLoginMessage, DeviceError> {
    let ak = auth_key(v);
    DeviceLoginMessage::new(
        alg,
        purpose(v),
        v.input_array("challenge"),
        account(v),
        device(v),
        ak.as_ref(),
    )
}

fn op_message(v: &Vector, alg: SignAlg) -> Result<DeviceOpMessage, DeviceError> {
    let op = OpCode::from_code(u8::try_from(v.input_u64("op_code")).unwrap())?;
    let target = OpTarget::from_bytes(op, &v.input_hex("target"))?;
    DeviceOpMessage::new(
        alg,
        op,
        v.input_array("challenge"),
        account(v),
        device(v),
        target,
        &v.input_hex("body"),
    )
}

/// Signs (Ed25519) or takes the expected signature (P-256), checks it against `expected.signature`,
/// and verifies it with the vector's key.
fn check_signature(
    v: &Vector,
    alg: SignAlg,
    encoded: &[u8],
    sign: impl Fn(&Ed25519Seed) -> [u8; 64],
) -> DevicePublicKey {
    match alg {
        SignAlg::Ed25519 => {
            let s = seed(v, "seed");
            let pk = s.public_key().unwrap();
            assert_hex_eq(&pk.to_bytes(), v.expected_str("public_key"), &v.name);
            let sig = sign(&s);
            assert_hex_eq(&sig, v.expected_str("signature"), &v.name);
            pk.verify(encoded, &sig).unwrap();
            DevicePublicKey::Ed25519(pk)
        }
        SignAlg::P256 => {
            DevicePublicKey::from_bytes(SignAlg::P256, &v.input_hex("public_key")).unwrap()
        }
    }
}

#[test]
fn device_vectors() {
    let file = VectorFile::load("device");
    file.check_header("device", "crypto.md §8");
    let mut seen = std::collections::BTreeSet::new();
    for v in &file.vectors {
        seen.insert(kind(v).to_owned());
        match kind(v) {
            "device-login" => {
                let alg = sign_alg(v, "sign_alg");
                let m = login_message(v, alg).unwrap();
                let encoded = m.encode();
                assert_hex_eq(&encoded, v.expected_str("message"), &v.name);
                assert_hex_eq(m.auth_key_hash(), v.expected_str("auth_key_hash"), &v.name);
                assert_eq!(DeviceLoginMessage::decode(&encoded).unwrap(), m);
                let key = check_signature(v, alg, &encoded, |s| m.sign(s).unwrap());
                m.verify(&key, &v.expected_hex("signature")).unwrap();
            }
            "device-op" => {
                let alg = sign_alg(v, "sign_alg");
                let m = op_message(v, alg).unwrap();
                let encoded = m.encode();
                assert_hex_eq(&encoded, v.expected_str("message"), &v.name);
                assert_hex_eq(m.body_hash(), v.expected_str("body_hash"), &v.name);
                assert_eq!(DeviceOpMessage::decode(&encoded).unwrap(), m);
                let key = check_signature(v, alg, &encoded, |s| m.sign(s).unwrap());
                m.verify(&key, &v.expected_hex("signature")).unwrap();
            }
            "device-login-verify" => {
                let result =
                    DevicePublicKey::from_bytes(sign_alg(v, "key_alg"), &v.input_hex("public_key"))
                        .and_then(|key| {
                            login_message(v, sign_alg(v, "sign_alg"))?
                                .verify(&key, &v.input_hex("signature"))
                        });
                check_error(v, result);
            }
            "device-op-verify" => {
                let result =
                    DevicePublicKey::from_bytes(sign_alg(v, "key_alg"), &v.input_hex("public_key"))
                        .and_then(|key| {
                            op_message(v, sign_alg(v, "sign_alg"))?
                                .verify(&key, &v.input_hex("signature"))
                        });
                check_error(v, result);
            }
            "device-key-change" | "device-key-change-verify" => {
                let m = DeviceKeyChangeMessage::new(
                    DevicePublicKey::from_bytes(
                        sign_alg(v, "new_sign_alg"),
                        &v.input_hex("new_public_key"),
                    )
                    .unwrap(),
                    v.input_array("challenge"),
                    account(v),
                    device(v),
                    DevicePublicKey::from_bytes(
                        sign_alg(v, "old_sign_alg"),
                        &v.input_hex("old_public_key"),
                    )
                    .unwrap(),
                );
                if kind(v) == "device-key-change" {
                    assert_hex_eq(&m.encode(), v.expected_str("message"), &v.name);
                    m.verify(&v.expected_hex("signature")).unwrap();
                } else {
                    check_error(v, m.verify(&v.input_hex("signature")));
                }
            }
            "local-blob" => {
                let ctx = local_ctx(v);
                let boot_id = v.input_array::<16>("boot_id");
                let not_after = v.input_u64("not_after_ms");
                let kek = kek(v);
                assert_hex_eq(
                    &local_unlock_ad(&ctx, &boot_id, not_after),
                    v.expected_str("ad"),
                    &v.name,
                );
                let mut rng = v.strict_rng();
                let (wrap_key, blob) =
                    seal_local_unlock(&mut rng, &kek, &ctx, &boot_id, not_after).unwrap();
                assert!(rng.is_exhausted(), "{}: unused rng", v.name);
                assert_hex_eq(
                    wrap_key.expose_secret(),
                    v.expected_str("local_wrap_key"),
                    &v.name,
                );
                assert_hex_eq(&blob, v.expected_str("local_blob"), &v.name);
                let platform_wrap = v.input_hex("platform_wrap");
                let stored =
                    encode_stored_local_unlock(&blob, &platform_wrap, &boot_id, not_after).unwrap();
                assert_hex_eq(&stored, v.expected_str("stored"), &v.name);
                let parsed =
                    StoredLocalUnlock::parse(&stored, &boot_id, v.input_u64("now_ms")).unwrap();
                assert_eq!(parsed.platform_wrap(), platform_wrap.as_slice());
                assert_eq!(parsed.not_after_ms(), not_after);
                assert_eq!(parsed.boot_id(), &boot_id);
                assert_eq!(parsed.open(&wrap_key, &ctx).unwrap(), kek);
            }
            "local-blob-open" => {
                let ctx = local_ctx(v);
                let stored = v.input_hex("stored");
                let key = LocalWrapKey::from_secret(secret(v, "local_wrap_key"));
                let result = StoredLocalUnlock::parse(
                    &stored,
                    &v.input_array("current_boot_id"),
                    v.input_u64("now_ms"),
                )
                .and_then(|s| s.open(&key, &ctx));
                if v.error.is_some() {
                    check_error(v, result);
                } else {
                    assert_hex_eq(
                        result.unwrap().expose_secret(),
                        v.expected_str("kek"),
                        &v.name,
                    );
                }
            }
            "device-key-blob" => {
                let kek = kek(v);
                let s = seed(v, "seed");
                let mut rng = v.strict_rng();
                let blob = wrap_device_key(&mut rng, &kek, &s, &account(v), &device(v)).unwrap();
                assert!(rng.is_exhausted(), "{}: unused rng", v.name);
                assert_hex_eq(
                    &pvault_core::device::device_key_ad(&account(v), &device(v)),
                    v.expected_str("ad"),
                    &v.name,
                );
                assert_hex_eq(&blob, v.expected_str("blob"), &v.name);
                let back = unwrap_device_key(&kek, &blob, &account(v), &device(v)).unwrap();
                assert_eq!(back, s);
                assert_hex_eq(
                    &back.public_key().unwrap().to_bytes(),
                    v.expected_str("public_key"),
                    &v.name,
                );
            }
            "device-key-blob-open" => {
                let result =
                    unwrap_device_key(&kek(v), &v.input_hex("blob"), &account(v), &device(v));
                check_error(v, result);
            }
            "boot-marker" => {
                assert_hex_eq(
                    &boot_marker(&v.input_array("boot_id"), &device(v)),
                    v.expected_str("boot_marker"),
                    &v.name,
                );
            }
            other => panic!("{}: unknown kind {other}", v.name),
        }
    }
    // Coverage of the §13 plan: every kind present, every purpose and every op code.
    for k in [
        "device-login",
        "device-op",
        "device-login-verify",
        "device-op-verify",
        "local-blob",
        "local-blob-open",
        "device-key-blob",
        "device-key-blob-open",
        "boot-marker",
        "device-key-change",
        "device-key-change-verify",
    ] {
        assert!(seen.contains(k), "no {k} vectors");
    }
    for p in Purpose::ALL.into_iter().filter(|p| *p != Purpose::Op) {
        for alg in [1, 2] {
            assert!(
                file.positive().any(|v| kind(v) == "device-login"
                    && v.input_str("purpose") == p.name()
                    && v.input_u64("sign_alg") == alg),
                "purpose {} alg {alg}",
                p.name()
            );
        }
    }
    for op in OpCode::ALL {
        assert!(
            file.positive()
                .any(|v| kind(v) == "device-op" && v.input_u64("op_code") == u64::from(op.code())),
            "op {op:?}"
        );
    }
    for code in [
        "stale_boot_id",
        "expired",
        "signature_high_s",
        "sign_alg_mismatch",
        "signature_invalid",
        "target_mismatch",
        "auth_key_binding",
    ] {
        assert!(
            file.negative().any(|v| v.error.as_deref() == Some(code)),
            "no {code} case"
        );
    }
}

fn local_ctx(v: &Vector) -> LocalUnlockContext {
    LocalUnlockContext {
        account_id: account(v),
        device_id: device(v),
        user_key_epoch: u32::try_from(v.input_u64("user_key_epoch")).unwrap(),
        kdf_params: KdfParams::from_bytes(&v.input_hex("kdf_params")).unwrap(),
    }
}

// ---------------------------------------------------------------------------------------------------

fn hex_field(obj: &Value, key: &str) -> Vec<u8> {
    common::decode_hex(obj[key].as_str().unwrap(), key)
}

#[test]
fn web_bundle_vectors() {
    let file = VectorFile::load("web-bundle");
    file.check_header("web-bundle", "crypto.md §16");
    for v in &file.vectors {
        match kind(v) {
            "web-bundle" => {
                let headers: Vec<BundleHeader> = v
                    .input_json("headers")
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|h| BundleHeader {
                        name: h["name"].as_str().unwrap().to_owned(),
                        value: hex_field(h, "value"),
                    })
                    .collect();
                let files_json = v.input_json("files").as_array().unwrap();
                let files: Vec<BundleFile> = files_json
                    .iter()
                    .map(|f| BundleFile {
                        path: f["path"].as_str().unwrap().to_owned(),
                        content_type: f["content_type"].as_str().unwrap().to_owned(),
                        sha256: hex_field(f, "sha256").try_into().unwrap(),
                    })
                    .collect();
                let m = WebBundleManifest {
                    release_counter: v.input_u64("release_counter"),
                    created_at_ms: v.input_u64("created_at_ms"),
                    version: v.input_str("version").to_owned(),
                    headers,
                    files,
                };
                assert_hex_eq(&m.encode_body().unwrap(), v.expected_str("body"), &v.name);
                let s = seed(v, "release_seed");
                let pk = s.public_key().unwrap();
                assert_hex_eq(
                    &pk.to_bytes(),
                    v.expected_str("release_public_key"),
                    &v.name,
                );
                let signed = m.sign_for_tests(&s).unwrap();
                assert_hex_eq(&signed, v.expected_str("manifest"), &v.name);
                assert_hex_eq(
                    &signed[signed.len() - 64..],
                    v.expected_str("signature"),
                    &v.name,
                );
                let back = WebBundleManifest::verify(&signed, &pk, None).unwrap();
                assert_eq!(back, m);
                for f in files_json {
                    back.check_file(
                        f["path"].as_str().unwrap(),
                        f["content_type"].as_str().unwrap(),
                        &hex_field(f, "content"),
                    )
                    .unwrap();
                }
                let served: Vec<(&str, &[u8])> = back
                    .headers
                    .iter()
                    .map(|h| (h.name.as_str(), h.value.as_slice()))
                    .collect();
                back.check_headers(&served).unwrap();
            }
            "web-bundle-verify" => {
                let pk =
                    Ed25519PublicKey::from_bytes(&v.input_array("release_public_key")).unwrap();
                let highest = v
                    .has_input("highest_seen")
                    .then(|| v.input_u64("highest_seen"));
                let result = WebBundleManifest::verify(&v.input_hex("manifest"), &pk, highest)
                    .and_then(|m| {
                        if v.has_input("fetch") {
                            let f = v.input_json("fetch");
                            m.check_file(
                                f["path"].as_str().unwrap(),
                                f["content_type"].as_str().unwrap(),
                                &hex_field(f, "content"),
                            )?;
                        }
                        if v.has_input("served_headers") {
                            let owned: Vec<(String, Vec<u8>)> = v
                                .input_json("served_headers")
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(|h| {
                                    (
                                        h["name"].as_str().unwrap().to_owned(),
                                        hex_field(h, "value"),
                                    )
                                })
                                .collect();
                            let served: Vec<(&str, &[u8])> = owned
                                .iter()
                                .map(|(n, x)| (n.as_str(), x.as_slice()))
                                .collect();
                            m.check_headers(&served)?;
                        }
                        Ok(m)
                    });
                if v.error.is_some() {
                    check_error(v, result);
                } else {
                    assert_eq!(
                        result.unwrap().release_counter,
                        v.expected_u64("release_counter"),
                        "{}",
                        v.name
                    );
                }
            }
            other => panic!("{}: unknown kind {other}", v.name),
        }
    }
    for code in [
        "release_counter_rollback",
        "file_hash_mismatch",
        "csp_mismatch",
        "signature_invalid",
    ] {
        assert!(
            file.negative().any(|v| v.error.as_deref() == Some(code)),
            "no {code} case"
        );
    }
}
