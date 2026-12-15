//! D74: `POST /v1/devices/{id}/key`, the in-place device key upgrade (api.md §4.10a, crypto.md §25):
//! the swap and what it ends, the idempotent resend, a refused replay, and every refusal.

mod common;

use common::*;
use http::Method;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use pvault_core::device::{
    DeviceKeyChangeMessage, DevicePublicKey, OpCode, OpTarget, Purpose, SignAlg, StepUpPurpose,
};
use pvault_core::encoding::{DeviceId, encode_b64url};
use pvault_core::rng::{OsRng, SecureRng};
use pvault_server::db::devices;
use pvault_server::db::sessions::{self, EndReason, SessionKind};
use pvault_server::db::{events, push};
use pvault_server::http::role::Platform;
use serde_json::{Value, json};

fn p256() -> SigningKey {
    loop {
        if let Ok(k) = SigningKey::from_slice(&OsRng.array::<32>().unwrap()) {
            return k;
        }
    }
}

fn pk(k: &SigningKey) -> Vec<u8> {
    k.verifying_key().to_sec1_point(false).as_bytes().to_vec()
}

/// The request parts for `dev` moving to `new`: the op challenge, the body (with the new key's
/// signature over `device-key-change`) and the current key's device-op signature.
struct Upgrade {
    challenge: [u8; 32],
    body: Vec<u8>,
    sig: [u8; 64],
}

fn upgrade(
    app: &TestApp,
    acct: &TestAccount,
    dev: &TestDevice,
    path_id: DeviceId,
    new: &SigningKey,
    tamper: impl FnOnce(&mut DeviceKeyChangeMessage, &mut Value),
) -> Upgrade {
    let challenge = app.challenge(acct.account_id, dev.device_id, Purpose::Op);
    let new_key = DevicePublicKey::from_bytes(SignAlg::P256, &pk(new)).unwrap();
    let old_key = DevicePublicKey::from_bytes(SignAlg::Ed25519, &dev.sign_pk).unwrap();
    let mut msg =
        DeviceKeyChangeMessage::new(new_key, challenge, acct.account_id, dev.device_id, old_key);
    let mut body = json!({ "sign_alg": 2, "sign_pk": encode_b64url(&pk(new)) });
    tamper(&mut msg, &mut body);
    let sig: Signature = new.sign(&msg.encode());
    let sig = sig.normalize_s();
    body["key_sig"] = json!(encode_b64url(&sig.to_bytes()));
    let body = serde_json::to_vec(&body).unwrap();
    let op_sig = dev.sign_op(
        OpCode::DeviceKey,
        challenge,
        acct.account_id,
        OpTarget::Device(path_id),
        &body,
    );
    Upgrade {
        challenge,
        body,
        sig: op_sig,
    }
}

async fn send(
    app: &TestApp,
    s: &TestSession,
    path_id: DeviceId,
    u: &Upgrade,
    idem: &str,
) -> TestResponse {
    app.req(
        Method::POST,
        &format!("/v1/devices/{}/key", path_id.to_b64url()),
    )
    .session(s)
    .idem(idem)
    .header("content-type", "application/json")
    .body(u.body.clone())
    .device_op_raw(&u.challenge, &u.sig)
    .send()
    .await
}

fn row(app: &TestApp, dev: DeviceId) -> devices::DeviceRow {
    app.db(move |c| devices::get(c, &dev)).unwrap()
}

fn grant(app: &TestApp, s: &TestSession, dev: &TestDevice) {
    app.grant_stepup(
        s,
        StepUpPurpose::DeviceKey,
        Some(dev.device_id.as_bytes().to_vec()),
    );
}

#[tokio::test]
async fn upgrade_swaps_the_key_keeps_the_device_and_ends_the_other_sessions() {
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("alex");
    let other = app.login(&acct, &dev, SessionKind::Mp, &LAPTOP);
    let new = p256();
    grant(&app, &s, &dev);
    let u = upgrade(&app, &acct, &dev, dev.device_id, &new, |_, _| {});
    let idem = idem_key();
    let r = send(&app, &s, dev.device_id, &u, &idem).await;
    r.assert_status(200);
    let j = r.json();
    assert_eq!(j["device_id"], dev.device_id.to_b64url());
    assert_eq!(j["sign_alg"], 2);
    assert_eq!(j["quick_unlock"], true, "a linux TPM key may quick-unlock");
    let d = row(&app, dev.device_id);
    assert_eq!(d.sign_alg, SignAlg::P256);
    assert_eq!(d.sign_pk, pk(&new));
    assert!(d.quick_unlock && !d.is_revoked());

    // The calling session goes on; the other one was opened with the old key and ended.
    app.req(Method::GET, "/v1/session")
        .session(&s)
        .send()
        .await
        .assert_status(200);
    let sid = other.session_id;
    let o = app.db(move |c| sessions::get(c, &sid)).unwrap();
    assert_eq!(o.end_reason, Some(EndReason::Logout));

    // The same request again with the same Idempotency-Key: the stored answer, nothing new.
    let again = send(&app, &s, dev.device_id, &u, &idem).await;
    again.assert_status(200);
    assert_eq!(again.json(), j);

    // A replay under another key: the challenge is spent (and the old key no longer verifies).
    send(&app, &s, dev.device_id, &u, &idem_key())
        .await
        .assert_error(401, "signature_invalid");

    // The old key opens nothing any more: a device op signed with it is refused.
    app.req(
        Method::POST,
        &format!("/v1/devices/{}/revoke", dev.device_id.to_b64url()),
    )
    .session(&s)
    .idem(&idem_key())
    .header("content-type", "application/json")
    .body(b"{}".to_vec())
    .device_op(
        &dev,
        acct.account_id,
        OpCode::RevokeDevice,
        OpTarget::Device(dev.device_id),
    )
    .send()
    .await
    .assert_error(401, "signature_invalid");

    // Event, audit, Pushover; the device list shows the new key to every device.
    let a = acct.account_id;
    let ev = app.db(move |c| events::list_after(c, &a, 0, 50));
    let last = ev.last().unwrap();
    assert_eq!(last.kind, "device_key_changed");
    let det: Value = serde_json::from_str(&last.detail).unwrap();
    assert_eq!(det["sign_alg"], 2);
    let audit: Vec<(String, String)> = app.db(|c| {
        let mut st = c.prepare("SELECT event, detail FROM audit_log ORDER BY id")?;
        let r = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(r)
    });
    let (ev_name, detail) = audit.last().unwrap();
    assert_eq!(ev_name, "device_key_changed");
    let detail: Value = serde_json::from_str(detail).unwrap();
    assert_eq!(
        (
            detail["old_sign_alg"].as_u64(),
            detail["new_sign_alg"].as_u64()
        ),
        (Some(1), Some(2))
    );
    assert!(
        !detail.to_string().contains(&encode_b64url(&pk(&new))),
        "no keys in the audit"
    );
    let p = app.db(|c| push::pending(c, 50));
    assert!(
        p.iter()
            .any(|m| m.title.contains("device key changed") && m.message.contains("TPM key")),
        "{p:?}"
    );
    let list = app
        .req(Method::GET, "/v1/devices")
        .session(&s)
        .send()
        .await
        .json();
    let me = list
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["device_id"] == dev.device_id.to_b64url())
        .unwrap();
    assert_eq!(me["sign_alg"], 2);
    assert_eq!(me["key_fingerprint"].as_str().unwrap().len(), 19);
}

#[tokio::test]
async fn upgrade_refusals() {
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("alex");
    let new = p256();
    let unchanged = |app: &TestApp| {
        let d = row(app, dev.device_id);
        assert_eq!(d.sign_alg, SignAlg::Ed25519);
        assert_eq!(d.sign_pk, dev.sign_pk.to_vec());
    };

    // No step-up.
    let u = upgrade(&app, &acct, &dev, dev.device_id, &new, |_, _| {});
    send(&app, &s, dev.device_id, &u, &idem_key())
        .await
        .assert_error(403, "stepup_required");
    unchanged(&app);

    // A step-up for another purpose doesn't count.
    app.grant_stepup(&s, StepUpPurpose::Policy, None);
    let u = upgrade(&app, &acct, &dev, dev.device_id, &new, |_, _| {});
    send(&app, &s, dev.device_id, &u, &idem_key())
        .await
        .assert_error(403, "stepup_required");

    // The new key's signature over another challenge (or for another device) is no proof.
    grant(&app, &s, &dev);
    let u = upgrade(&app, &acct, &dev, dev.device_id, &new, |m, _| {
        let k = *m.new_key();
        *m = DeviceKeyChangeMessage::new(
            k,
            [7; 32],
            acct.account_id,
            dev.device_id,
            DevicePublicKey::from_bytes(SignAlg::Ed25519, &dev.sign_pk).unwrap(),
        );
    });
    send(&app, &s, dev.device_id, &u, &idem_key())
        .await
        .assert_error(401, "signature_invalid");
    unchanged(&app);

    // Only P-256 is a target (an Ed25519 "new" key is refused).
    grant(&app, &s, &dev);
    let u = upgrade(&app, &acct, &dev, dev.device_id, &new, |_, b| {
        b["sign_alg"] = json!(1);
    });
    let r = send(&app, &s, dev.device_id, &u, &idem_key()).await;
    r.assert_error(400, "bad_request");
    assert_eq!(r.json()["error"]["details"]["field"], "sign_alg");

    // Another device's id in the path.
    let other = TestDevice::new(Platform::Linux);
    app.seed_device(&acct, &other);
    let u = upgrade(&app, &acct, &dev, other.device_id, &new, |_, _| {});
    send(&app, &s, other.device_id, &u, &idem_key())
        .await
        .assert_error(403, "forbidden");

    // An `unlock` session can't.
    let su = app.login(&acct, &dev, SessionKind::Unlock, &PHONE);
    app.grant_stepup(
        &su,
        StepUpPurpose::DeviceKey,
        Some(dev.device_id.as_bytes().to_vec()),
    );
    let u = upgrade(&app, &acct, &dev, dev.device_id, &new, |_, _| {});
    let r = send(&app, &su, dev.device_id, &u, &idem_key()).await;
    r.assert_error(403, "forbidden");
    assert_eq!(r.json()["error"]["details"]["reason"], "session_kind");
    unchanged(&app);

    // The extension isn't a native app.
    let ext = TestDevice::new(Platform::Extension);
    app.seed_device(&acct, &ext);
    let se = app.login(&acct, &ext, SessionKind::Mp, &PHONE);
    let u = upgrade(&app, &acct, &ext, ext.device_id, &new, |_, _| {});
    send(&app, &se, ext.device_id, &u, &idem_key())
        .await
        .assert_error(403, "native_app_required");

    // A key another device already has.
    let taken = p256();
    app.db({
        let (id, pk) = (other.device_id, pk(&taken));
        move |c| {
            c.execute(
                "UPDATE devices SET sign_alg = 2, sign_pk = ?2 WHERE device_id = ?1",
                rusqlite::params![&id.as_bytes()[..], pk],
            )?;
            Ok(())
        }
    });
    grant(&app, &s, &dev);
    let u = upgrade(&app, &acct, &dev, dev.device_id, &taken, |_, _| {});
    let r = send(&app, &s, dev.device_id, &u, &idem_key()).await;
    r.assert_error(400, "bad_request");
    assert_eq!(r.json()["error"]["details"]["field"], "sign_pk");
    unchanged(&app);

    // After a real upgrade, no second one (P-256 → anything is refused); the request is signed
    // with the device's current (P-256) key, as the core would.
    grant(&app, &s, &dev);
    let u = upgrade(&app, &acct, &dev, dev.device_id, &new, |_, _| {});
    send(&app, &s, dev.device_id, &u, &idem_key())
        .await
        .assert_status(200);
    grant(&app, &s, &dev);
    let newer = p256();
    let ch = app.challenge(acct.account_id, dev.device_id, Purpose::Op);
    let body = serde_json::to_vec(&json!({
        "sign_alg": 2,
        "sign_pk": encode_b64url(&pk(&newer)),
        "key_sig": encode_b64url(&[0u8; 64]),
    }))
    .unwrap();
    let op = pvault_core::device::DeviceOpMessage::new(
        SignAlg::P256,
        OpCode::DeviceKey,
        ch,
        acct.account_id,
        dev.device_id,
        OpTarget::Device(dev.device_id),
        &body,
    )
    .unwrap();
    let sig: Signature = new.sign(&op.encode());
    let r = app
        .req(
            Method::POST,
            &format!("/v1/devices/{}/key", dev.device_id.to_b64url()),
        )
        .session(&s)
        .idem(&idem_key())
        .header("content-type", "application/json")
        .body(body)
        .device_op_raw(&ch, &sig.normalize_s().to_bytes())
        .send()
        .await;
    r.assert_error(400, "bad_request");
    assert_eq!(
        r.json()["error"]["details"]["reason"],
        "already_hardware_key"
    );
    assert_eq!(row(&app, dev.device_id).sign_pk, pk(&new));
}

#[tokio::test]
async fn stepup_begin_for_device_key_is_own_device_and_mp_only() {
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("alex");
    signup_webauthn_support_seed(&app, &acct);
    let begin = |s: &TestSession, target: DeviceId| {
        app.req(Method::POST, "/v1/stepup/begin")
            .session(s)
            .json(&json!({ "purpose": "device_key", "target": target.to_b64url() }))
            .send()
    };
    let other = TestDevice::new(Platform::Linux);
    app.seed_device(&acct, &other);
    begin(&s, other.device_id)
        .await
        .assert_error(403, "forbidden");
    let su = app.login(&acct, &dev, SessionKind::Unlock, &PHONE);
    begin(&su, dev.device_id)
        .await
        .assert_error(403, "forbidden");
    app.req(Method::POST, "/v1/stepup/begin")
        .session(&s)
        .json(&json!({ "purpose": "device_key" }))
        .send()
        .await
        .assert_error(400, "bad_request");
    begin(&s, dev.device_id).await.assert_status(200);
}

mod signup_webauthn_support;

fn signup_webauthn_support_seed(app: &TestApp, acct: &TestAccount) {
    signup_webauthn_support::seed_key(
        app,
        acct.account_id,
        &signup_webauthn_support::Key::new(),
        "k1",
    );
}
