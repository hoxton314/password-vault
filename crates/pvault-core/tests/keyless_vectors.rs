//! `keyless.json` (crypto.md §26.4, §26.5, §26.11; D76): the `device-approval` and `approval-key`
//! messages, the App Attest `clientDataHash` and the typed approval code. Expected values come from
//! the independent Python generator `tests/vectors/gen/keyless_vectors.py`, never from this crate.

mod common;

use common::{Vector, VectorFile, assert_hex_eq};
use pvault_core::device::{
    ApprovalCode, ApprovalKeyMessage, DeviceApprovalMessage, DeviceError, DevicePublicKey, OpCode,
    OpTarget, P256PublicKey, SignAlg, app_attest_client_data_hash,
};
use pvault_core::encoding::{AccountId, ApprovalId, DeviceId};

fn approval_msg(v: &Vector) -> Result<DeviceApprovalMessage, DeviceError> {
    let op = OpCode::from_code(u8::try_from(v.input_u64("op_code")).unwrap())?;
    let target = OpTarget::from_bytes(op, &v.input_hex("target"))?;
    DeviceApprovalMessage::new(
        op,
        v.input_array("challenge"),
        AccountId::from_bytes(v.input_array("account_id")),
        DeviceId::from_bytes(v.input_array("device_id")),
        target,
        &v.input_hex("body"),
    )
}

fn approval_pk(v: &Vector) -> P256PublicKey {
    P256PublicKey::from_sec1_uncompressed(&v.input_hex("approval_pk")).unwrap()
}

fn approval_key_msg(v: &Vector) -> ApprovalKeyMessage {
    let alg = SignAlg::from_code(u8::try_from(v.input_u64("device_sign_alg")).unwrap()).unwrap();
    ApprovalKeyMessage::new(
        approval_pk(v),
        v.input_array("challenge"),
        AccountId::from_bytes(v.input_array("account_id")),
        DeviceId::from_bytes(v.input_array("device_id")),
        DevicePublicKey::from_bytes(alg, &v.input_hex("device_public_key")).unwrap(),
    )
}

fn expect_err<T: core::fmt::Debug>(v: &Vector, r: Result<T, DeviceError>) {
    let code = v.error.as_deref().unwrap();
    match r {
        Ok(t) => panic!("{}: expected {code}, got {t:?}", v.name),
        Err(e) => assert_eq!(e.code(), code, "{}", v.name),
    }
}

#[test]
fn keyless_vectors() {
    let file = VectorFile::load("keyless");
    file.check_header("keyless", "crypto.md §26");
    let mut kinds = std::collections::BTreeMap::<String, usize>::new();
    for v in &file.vectors {
        let kind = v.input_str("kind");
        *kinds.entry(kind.to_owned()).or_default() += 1;
        match kind {
            "device-approval" => {
                let m = approval_msg(v).unwrap();
                assert_hex_eq(&m.encode(), v.expected_str("message"), &v.name);
                m.verify(&approval_pk(v), &v.expected_hex("signature"))
                    .unwrap_or_else(|e| panic!("{}: {e:?}", v.name));
            }
            "device-approval-verify" => {
                let r = approval_msg(v)
                    .and_then(|m| m.verify(&approval_pk(v), &v.input_hex("signature")));
                expect_err(v, r);
            }
            "approval-key" => {
                let m = approval_key_msg(v);
                assert_hex_eq(&m.encode(), v.expected_str("message"), &v.name);
                m.verify(&v.expected_hex("signature")).unwrap();
                m.verify_device(&v.expected_hex("device_signature"))
                    .unwrap();
                if v.has_input("device_seed") {
                    let seed = pvault_core::sig::Ed25519Seed::from_secret(
                        pvault_core::secret::SecretArray::from_array(v.input_array("device_seed")),
                    );
                    assert_hex_eq(
                        &m.sign_device(&seed).unwrap(),
                        v.expected_str("device_signature"),
                        &v.name,
                    );
                }
            }
            "approval-key-device-verify" => {
                expect_err(
                    v,
                    approval_key_msg(v).verify_device(&v.input_hex("signature")),
                );
            }
            "approval-key-verify" => {
                expect_err(v, approval_key_msg(v).verify(&v.input_hex("signature")));
            }
            "app-attest" => {
                let dev =
                    DevicePublicKey::from_bytes(SignAlg::P256, &v.input_hex("device_public_key"))
                        .unwrap();
                let got =
                    app_attest_client_data_hash(&v.input_array("challenge"), &dev, &approval_pk(v));
                assert_hex_eq(&got, v.expected_str("client_data_hash"), &v.name);
            }
            "approval-code" => {
                let c = ApprovalCode::from_bits(v.input_array("bits"));
                let id = ApprovalId::from_bytes(v.input_array("approval_id"));
                assert_eq!(c.as_str(), v.expected_str("code"), "{}", v.name);
                assert_eq!(c.display(), v.expected_str("display"), "{}", v.name);
                assert_hex_eq(&c.hash(&id), v.expected_str("code_hash"), &v.name);
                assert_eq!(ApprovalCode::parse(&c.display()).unwrap(), c);
            }
            "approval-code-typed" => {
                let r = ApprovalCode::parse(v.input_str("typed"));
                if v.error.is_some() {
                    expect_err(v, r);
                } else {
                    let c = r.unwrap();
                    let id = ApprovalId::from_bytes(v.input_array("approval_id"));
                    assert_eq!(c.as_str(), v.expected_str("code"), "{}", v.name);
                    assert_hex_eq(&c.hash(&id), v.expected_str("code_hash"), &v.name);
                    assert!(c.matches(&id, &v.expected_array("code_hash")));
                }
            }
            other => panic!("{}: unknown kind {other}", v.name),
        }
    }
    for k in [
        "device-approval",
        "device-approval-verify",
        "approval-key",
        "approval-key-verify",
        "approval-key-device-verify",
        "app-attest",
        "approval-code",
        "approval-code-typed",
    ] {
        assert!(kinds.get(k).copied().unwrap_or(0) > 0, "no {k} vectors");
    }
}
