//! IP-6 round 2 (D92 Q-A): every Android chain carries the challenge of the request that registers
//! its key. Row 71 gives enrolment its challenge before the keys exist; row 69 attests an existing
//! phone by replacing its key. Synthetic Keystore chains from a test root pinned as a Google root.

mod android_support;
mod common;
mod signup_webauthn_support;

use android_support::*;
use common::*;
use http::Method;
use p256::ecdsa::SigningKey;
use p256::ecdsa::signature::Signer;
use pvault_core::device::{
    ApprovalKeyMessage, DeviceApprovalMessage, DeviceKeyChangeMessage, DeviceLoginMessage,
    DeviceOpMessage, DevicePublicKey, OpCode, OpTarget, P256PublicKey, Purpose, SignAlg,
};
use pvault_core::encoding::{ApprovalId, DeviceId, decode_b64url_array, encode_b64url};
use pvault_core::rng::OsRng;
use pvault_server::auth::session::{NewSession, absolute_expiry};
use pvault_server::db::accounts::{AccountState, DEFAULT_MP_MAX_AGE_S};
use pvault_server::db::devices::{self, DeviceRow};
use pvault_server::db::sessions::SessionKind;
use pvault_server::http::role::Platform;
use pvault_server::keyless::{self, AttestationRecord, Mode};
use pvault_server::policy::ServerPolicyConfig;
use serde_json::{Value, json};
use signup_webauthn_support as wa;

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const HOUR: i64 = 3_600_000;

fn sig(k: &SigningKey, msg: &[u8]) -> [u8; 64] {
    let s: p256::ecdsa::Signature = k.sign(msg);
    s.normalize_s().to_bytes().into()
}

/// The device key's Keystore parameters (strong biometric only, 900 s).
fn device_kd(ch: [u8; 32]) -> Kd {
    Kd {
        challenge: ch,
        user_auth_type: 2,
        auth_timeout: Some(900),
        locked: true,
    }
}

fn chain(p: &Pki, k: &SigningKey, kd: &Kd) -> Vec<String> {
    [
        leaf(p, k, kd, Some(false)),
        p.inter_der.clone(),
        p.root_der.clone(),
    ]
    .iter()
    .map(|c| encode_b64url(c))
    .collect()
}

struct World {
    app: TestApp,
    acct: TestAccount,
    pki: Pki,
}

async fn world() -> World {
    let app = TestApp::with_config(|c| {
        c.policy = ServerPolicyConfig::from_policy_toml(
            "[accounts]\nmin_security_keys = 0\n[keyless]\ndelay_default = \"24h\"\n[webauthn]\nwithout_mds = \"yubikey\"",
        )
        .unwrap();
        c.policy.android_package = Some(PKG.into());
        c.policy.android_cert_sha256 = vec![DIGEST];
    })
    .await;
    let writer = DeviceId::random(&mut OsRng).unwrap();
    let acct = app.seed_account("alice", writer);
    let aid = acct.account_id;
    let now = app.now();
    app.db(move |c| {
        keyless::set_mode(c, &aid, Mode::Keyless, Some(24 * 3600))?;
        // A fresh (empty) status list.
        c.execute(
            "INSERT INTO android_status_cache (id, body, fetched_at, max_age_s) VALUES (1, ?1, ?2, 86400)",
            rusqlite::params![br#"{"entries":{}}"#.to_vec(), now],
        )?;
        Ok(())
    });
    World {
        app,
        acct,
        pki: pki(),
    }
}

/// An enrolled device: id, device key, approval key.
struct Dev {
    id: DeviceId,
    sk: SigningKey,
    ask: SigningKey,
}

impl World {
    fn seed(&self, platform: Platform, attested: bool) -> Dev {
        self.seed_at(platform, attested, self.app.now() - HOUR)
    }

    /// As [`seed`](Self::seed), enrolled at `at` (seniority: the earlier device is senior).
    fn seed_at(&self, platform: Platform, attested: bool, at: i64) -> Dev {
        let d = Dev {
            id: DeviceId::random(&mut OsRng).unwrap(),
            sk: key(),
            ask: key(),
        };
        let row = DeviceRow {
            device_id: d.id,
            account_id: self.acct.account_id,
            name: "phone".into(),
            platform,
            sign_alg: SignAlg::P256,
            sign_pk: sec1(&d.sk),
            quick_unlock: false,
            enrolled_at: at,
            enrolled_with_credential: None,
            enrolled_node: PHONE.stable_id.into(),
            last_seen_at: None,
            last_seen_node: None,
            last_mp_login_at: Some(at),
            boot_marker: None,
            revoked_at: None,
            revoked_by: None,
            revoke_reason: None,
            enrolled_origin: "test".into(),
        };
        let (id, apk) = (d.id, sec1(&d.ask));
        self.app.db(move |c| {
            devices::insert(c, &row)?;
            keyless::set_approval_key(c, &id, &apk)?;
            if attested {
                keyless::set_attested(
                    c,
                    &id,
                    &AttestationRecord {
                        format: "tpm",
                        digest: [1; 32],
                        revocation: Some("checked"),
                        ek_allowlisted: false,
                        app_attest: None,
                    },
                    at,
                )?;
            }
            Ok(())
        });
        d
    }

    fn session(&self, d: &Dev) -> TestSession {
        let now = self.app.now();
        let new = NewSession {
            account_id: self.acct.account_id,
            device_id: d.id,
            kind: SessionKind::Mp,
            node_stable_id: PHONE.stable_id.into(),
            absolute_expires_at: absolute_expiry(SessionKind::Mp, now, now, DEFAULT_MP_MAX_AGE_S),
            account_state: AccountState::Active,
        };
        let rng = self.app.state.rng.clone();
        let issued = self
            .app
            .db(move |c| pvault_server::auth::session::create(c, rng.as_ref(), now, &new));
        TestSession {
            session_id: issued.session_id,
            token: issued.token().to_owned(),
            kind: SessionKind::Mp,
            next_challenge: issued.next_challenge.challenge,
        }
    }

    /// A device-op request over challenge `ch`, signed by `d` (and its approval key with `approval`).
    #[allow(clippy::too_many_arguments)]
    async fn op(
        &self,
        d: &Dev,
        s: &TestSession,
        ch: [u8; 32],
        path: &str,
        op: OpCode,
        target: OpTarget,
        body: &Value,
        approval: bool,
    ) -> TestResponse {
        let bytes = serde_json::to_vec(body).unwrap();
        let msg = DeviceOpMessage::new(
            SignAlg::P256,
            op,
            ch,
            self.acct.account_id,
            d.id,
            target.clone(),
            &bytes,
        )
        .unwrap()
        .encode();
        let mut r = self
            .app
            .req(Method::POST, path)
            .session(s)
            .idem(&idem_key())
            .body(bytes.clone())
            .header("content-type", "application/json")
            .device_op_raw(&ch, &sig(&d.sk, &msg));
        if approval {
            let am = DeviceApprovalMessage::new(op, ch, self.acct.account_id, d.id, target, &bytes)
                .unwrap()
                .encode();
            r = r.header("pvault-approval-sig", &encode_b64url(&sig(&d.ask, &am)));
        }
        r.send().await
    }

    async fn attest_challenge(&self, device: DeviceId, purpose: &str) -> TestResponse {
        self.app
            .req(Method::POST, "/v1/attestation/challenge")
            .json(&json!({
                "account_id": self.acct.account_id.to_b64url(),
                "device_id": device.to_b64url(),
                "purpose": purpose,
            }))
            .send()
            .await
    }

    fn facts(&self, id: DeviceId) -> keyless::DeviceFacts {
        self.app.db(move |c| keyless::facts(c, &id))
    }
}

fn b64_32(v: &Value) -> [u8; 32] {
    decode_b64url_array::<32>(v.as_str().unwrap()).unwrap()
}

#[tokio::test]
async fn android_enrolment_makes_its_keys_with_an_earlier_challenge() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let approver = w.seed(Platform::Linux, true);
    let sa = w.session(&approver);
    // The new phone asks for its challenge before it has keys (row 71).
    let id = DeviceId::random(&mut OsRng).unwrap();
    let r = w.attest_challenge(id, "enrol").await;
    r.assert_status(200);
    let ach = b64_32(&r.json()["challenge"]);
    assert!(r.json()["expires_at"].as_i64().unwrap() > w.app.now());
    // Both keys are made with it.
    let (sk, ask) = (key(), key());
    let begin = json!({
        "account_id": w.acct.account_id.to_b64url(),
        "auth_key": w.acct.auth_key_b64(),
        "device": { "device_id": id.to_b64url(), "name": "phone", "platform": "android", "sign_alg": 2, "sign_pk": encode_b64url(&sec1(&sk)) },
        "attest_challenge": encode_b64url(&ach),
    });
    let r = w
        .app
        .req(Method::POST, "/v1/enrol/begin")
        .json(&begin)
        .send()
        .await;
    r.assert_status(200);
    let j = r.json();
    // The flow's challenge is the row-71 one.
    assert_eq!(b64_32(&j["challenge"]), ach);
    let approval_id =
        ApprovalId::from_b64url(j["approval"]["approval_id"].as_str().unwrap()).unwrap();
    let code = j["approval"]["code"].as_str().unwrap().to_owned();
    // Single use: a second begin with it is refused.
    let again = w
        .app
        .req(Method::POST, "/v1/enrol/begin")
        .json(&begin)
        .send()
        .await;
    again.assert_status(400);
    assert_eq!(
        again.json()["error"]["details"]["field"],
        "attest_challenge"
    );
    // Approved by an enrolled device.
    let ch = w.app.challenge(w.acct.account_id, approver.id, Purpose::Op);
    w.op(
        &approver,
        &sa,
        ch,
        &format!("/v1/approvals/{approval_id}/approve"),
        OpCode::ApprovalApprove,
        OpTarget::Approval(approval_id),
        &json!({ "code": code }),
        true,
    )
    .await
    .assert_status(204);
    // Finish with both chains over that challenge.
    let am = ApprovalKeyMessage::new(
        P256PublicKey::from_sec1_uncompressed(&sec1(&ask)).unwrap(),
        ach,
        w.acct.account_id,
        id,
        DevicePublicKey::from_bytes(SignAlg::P256, &sec1(&sk)).unwrap(),
    )
    .encode();
    let login = DeviceLoginMessage::new(
        SignAlg::P256,
        Purpose::Enrol,
        ach,
        w.acct.account_id,
        id,
        None,
    )
    .unwrap()
    .encode();
    let fin = json!({
        "approval_id": approval_id.to_b64url(),
        "challenge": encode_b64url(&ach),
        "device_sig": encode_b64url(&sig(&sk, &login)),
        "approval_key": encode_b64url(&sec1(&ask)),
        "approval_key_sig": encode_b64url(&sig(&ask, &am)),
        "approval_key_device_sig": encode_b64url(&sig(&sk, &am)),
        "attestation": {
            "format": "android-key",
            "sign_key_chain": chain(&w.pki, &sk, &device_kd(ach)),
            "approval_key_chain": chain(&w.pki, &ask, &approval_kd(ach)),
        },
    });
    let r = w
        .app
        .req(Method::POST, "/v1/enrol/finish")
        .json(&fin)
        .send()
        .await;
    r.assert_status(200);
    let f = w.facts(id);
    assert!(f.attested);
    assert_eq!(f.approval_pk.as_deref(), Some(sec1(&ask).as_slice()));
}

#[tokio::test]
async fn attest_challenges_are_bound_to_account_device_and_purpose() {
    let _g = LOCK.lock().await;
    let w = world().await;
    w.attest_challenge(DeviceId::random(&mut OsRng).unwrap(), "login")
        .await
        .assert_status(400);
    let id = DeviceId::random(&mut OsRng).unwrap();
    let sk = key();
    let begin = |ach: [u8; 32], device: DeviceId| {
        json!({
            "account_id": w.acct.account_id.to_b64url(),
            "auth_key": w.acct.auth_key_b64(),
            "device": { "device_id": device.to_b64url(), "name": "phone", "platform": "android", "sign_alg": 2, "sign_pk": encode_b64url(&sec1(&sk)) },
            "attest_challenge": encode_b64url(&ach),
        })
    };
    // Another purpose.
    let ach = b64_32(&w.attest_challenge(id, "recover").await.json()["challenge"]);
    let r = w
        .app
        .req(Method::POST, "/v1/enrol/begin")
        .json(&begin(ach, id))
        .send()
        .await;
    r.assert_status(400);
    assert_eq!(r.json()["error"]["details"]["field"], "attest_challenge");
    // Another device.
    let ach = b64_32(&w.attest_challenge(id, "enrol").await.json()["challenge"]);
    let other = DeviceId::random(&mut OsRng).unwrap();
    let r = w
        .app
        .req(Method::POST, "/v1/enrol/begin")
        .json(&begin(ach, other))
        .send()
        .await;
    r.assert_status(400);
    assert_eq!(r.json()["error"]["details"]["field"], "attest_challenge");
    // Unknown.
    let r = w
        .app
        .req(Method::POST, "/v1/enrol/begin")
        .json(&begin([7; 32], id))
        .send()
        .await;
    r.assert_status(400);
    // Without one the flow is as before.
    let r = w
        .app
        .req(Method::POST, "/v1/enrol/begin")
        .json(&json!({
            "account_id": w.acct.account_id.to_b64url(),
            "auth_key": w.acct.auth_key_b64(),
            "device": { "device_id": id.to_b64url(), "name": "phone", "platform": "android", "sign_alg": 2, "sign_pk": encode_b64url(&sec1(&sk)) },
        }))
        .send()
        .await;
    r.assert_status(200);
}

fn attest_body(
    w: &World,
    d: &Dev,
    new: &SigningKey,
    ch: [u8; 32],
    chain_key: &SigningKey,
) -> Value {
    let msg = DeviceKeyChangeMessage::new(
        DevicePublicKey::from_bytes(SignAlg::P256, &sec1(new)).unwrap(),
        ch,
        w.acct.account_id,
        d.id,
        DevicePublicKey::from_bytes(SignAlg::P256, &sec1(&d.sk)).unwrap(),
    );
    json!({
        "auth_key": w.acct.auth_key_b64(),
        "attestation": {
            "format": "android-key",
            "sign_key_chain": chain(&w.pki, chain_key, &device_kd(ch)),
        },
        "device_key": {
            "sign_alg": 2,
            "sign_pk": encode_b64url(&sec1(new)),
            "key_sig": encode_b64url(&sig(new, &msg.encode())),
        },
    })
}

#[tokio::test]
async fn row_69_attests_an_android_phone_by_replacing_its_key() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let phone = w.seed(Platform::Android, false);
    let s = w.session(&phone);
    let path = format!("/v1/devices/{}/attest", phone.id);
    let target = OpTarget::Device(phone.id);
    // The current key's chain can't carry this request's challenge (it predates it): a chain for
    // the current key is refused even over the right challenge, as it would be a stale one.
    let ch = w.app.challenge(w.acct.account_id, phone.id, Purpose::Op);
    let new = key();
    // The evidence must be for the new key.
    let wrong = attest_body(&w, &phone, &new, ch, &key());
    w.op(
        &phone,
        &s,
        ch,
        &path,
        OpCode::Attest,
        target.clone(),
        &wrong,
        false,
    )
    .await
    .assert_error(422, "attestation_invalid");
    // The right one: a fresh key made with this request's challenge.
    let ch = w.app.challenge(w.acct.account_id, phone.id, Purpose::Op);
    let body = attest_body(&w, &phone, &new, ch, &new);
    let r = w
        .op(
            &phone,
            &s,
            ch,
            &path,
            OpCode::Attest,
            target.clone(),
            &body,
            false,
        )
        .await;
    r.assert_status(200);
    let id = phone.id;
    let row = w.app.db(move |c| devices::get(c, &id)).unwrap();
    assert_eq!(row.sign_pk, sec1(&new));
    let f = w.facts(phone.id);
    assert!(f.attested);
    // The old approval key had no chain for this device: dropped, register a fresh one.
    assert!(f.approval_pk.is_none());
    // Attested now: the rotation isn't offered again.
    let moved = Dev {
        id: phone.id,
        sk: new.clone(),
        ask: phone.ask.clone(),
    };
    let ch = w.app.challenge(w.acct.account_id, phone.id, Purpose::Op);
    let r = w
        .op(
            &moved,
            &s,
            ch,
            &path,
            OpCode::Attest,
            target,
            &attest_body(&w, &moved, &key(), ch, &key()),
            false,
        )
        .await;
    r.assert_status(400);
    assert_eq!(r.json()["error"]["details"]["field"], "device_key");
}

#[tokio::test]
async fn row_69_key_replacement_is_android_only() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let pc = w.seed(Platform::Linux, false);
    let s = w.session(&pc);
    let ch = w.app.challenge(w.acct.account_id, pc.id, Purpose::Op);
    let new = key();
    let r = w
        .op(
            &pc,
            &s,
            ch,
            &format!("/v1/devices/{}/attest", pc.id),
            OpCode::Attest,
            OpTarget::Device(pc.id),
            &attest_body(&w, &pc, &new, ch, &new),
            false,
        )
        .await;
    // The android-key format doesn't fit a Linux device, or the device_key is refused first.
    assert!(matches!(r.status.as_u16(), 400 | 422), "{}", r.status);
    let id = pc.id;
    let row = w.app.db(move |c| devices::get(c, &id)).unwrap();
    assert_eq!(row.sign_pk, sec1(&pc.sk));
}

// --- IP-6 round 3 (review gaps, D93) -----------------------------------------------------------

fn b64_err_field(r: &TestResponse) -> Value {
    r.json()["error"]["details"]["field"].clone()
}

fn enrol_begin_body(w: &World, id: DeviceId, sk: &SigningKey, ach: [u8; 32]) -> Value {
    json!({
        "account_id": w.acct.account_id.to_b64url(),
        "auth_key": w.acct.auth_key_b64(),
        "device": { "device_id": id.to_b64url(), "name": "phone", "platform": "android", "sign_alg": 2, "sign_pk": encode_b64url(&sec1(sk)) },
        "attest_challenge": encode_b64url(&ach),
    })
}

#[tokio::test]
async fn attest_challenges_expire_after_ten_minutes() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let id = DeviceId::random(&mut OsRng).unwrap();
    let sk = key();
    let r = w.attest_challenge(id, "enrol").await;
    let ach = b64_32(&r.json()["challenge"]);
    assert_eq!(
        r.json()["expires_at"].as_i64().unwrap(),
        w.app.now() + 600_000
    );
    w.app.advance(600_000);
    let r = w
        .app
        .req(Method::POST, "/v1/enrol/begin")
        .json(&enrol_begin_body(&w, id, &sk, ach))
        .send()
        .await;
    r.assert_status(400);
    assert_eq!(b64_err_field(&r), "attest_challenge");
}

#[tokio::test]
async fn a_mismatch_spends_the_attest_challenge() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let id = DeviceId::random(&mut OsRng).unwrap();
    let sk = key();
    let ach = b64_32(&w.attest_challenge(id, "enrol").await.json()["challenge"]);
    // Named by another device: refused, and spent (api row 71: either way).
    let other = DeviceId::random(&mut OsRng).unwrap();
    let r = w
        .app
        .req(Method::POST, "/v1/enrol/begin")
        .json(&enrol_begin_body(&w, other, &sk, ach))
        .send()
        .await;
    r.assert_status(400);
    let used: Option<i64> = w.app.db(move |c| {
        Ok(c.query_row(
            "SELECT used_at FROM attest_challenges WHERE challenge = ?1",
            [ach.to_vec()],
            |r| r.get(0),
        )?)
    });
    assert!(used.is_some());
    // The right device can't use it afterwards.
    let r = w
        .app
        .req(Method::POST, "/v1/enrol/begin")
        .json(&enrol_begin_body(&w, id, &sk, ach))
        .send()
        .await;
    r.assert_status(400);
    assert_eq!(b64_err_field(&r), "attest_challenge");
    // A request that fails after the spend (a device id already in use) spends it as well.
    let taken = w.seed(Platform::Android, true);
    let ach = b64_32(&w.attest_challenge(taken.id, "enrol").await.json()["challenge"]);
    w.app
        .req(Method::POST, "/v1/enrol/begin")
        .json(&enrol_begin_body(&w, taken.id, &sk, ach))
        .send()
        .await
        .assert_status(400);
    let used: Option<i64> = w.app.db(move |c| {
        Ok(c.query_row(
            "SELECT used_at FROM attest_challenges WHERE challenge = ?1",
            [ach.to_vec()],
            |r| r.get(0),
        )?)
    });
    assert!(used.is_some());
}

/// Row 66 body: a new approval key, its chain over `ch`, no device chain.
fn approval_key_body(w: &World, d: &Dev, new: &SigningKey, ch: [u8; 32]) -> Value {
    let am = ApprovalKeyMessage::new(
        P256PublicKey::from_sec1_uncompressed(&sec1(new)).unwrap(),
        ch,
        w.acct.account_id,
        d.id,
        DevicePublicKey::from_bytes(SignAlg::P256, &sec1(&d.sk)).unwrap(),
    )
    .encode();
    json!({
        "approval_pk": encode_b64url(&sec1(new)),
        "approval_key_sig": encode_b64url(&sig(new, &am)),
        "approval_key_device_sig": encode_b64url(&sig(&d.sk, &am)),
        "auth_key": w.acct.auth_key_b64(),
        "attestation": {
            "format": "android-key",
            "approval_key_chain": chain(&w.pki, new, &approval_kd(ch)),
        },
    })
}

#[tokio::test]
async fn row_66_needs_no_device_chain_only_on_an_attested_phone() {
    let _g = LOCK.lock().await;
    let w = world().await;
    for (attested, status) in [(true, 202), (false, 422)] {
        let phone = w.seed(Platform::Android, attested);
        let s = w.session(&phone);
        let ch = w.app.challenge(w.acct.account_id, phone.id, Purpose::Op);
        let new = key();
        let r = w
            .op(
                &phone,
                &s,
                ch,
                &format!("/v1/devices/{}/approval-key", phone.id),
                OpCode::ApprovalKey,
                OpTarget::Device(phone.id),
                &approval_key_body(&w, &phone, &new, ch),
                false,
            )
            .await;
        r.assert_status(status);
        if attested {
            // D100 F5: the summary names the device under api §19.2's key.
            assert_eq!(r.json()["action"]["summary"]["target_name"], "phone");
        }
        if !attested {
            // The current key's chain is missing: an unattested phone attests through row 69.
            assert_eq!(r.code().as_deref(), Some("attestation_invalid"));
        }
    }
}

#[tokio::test]
async fn row_69_key_replacement_refusals() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let phone = w.seed(Platform::Android, false);
    let s = w.session(&phone);
    let path = format!("/v1/devices/{}/attest", phone.id);
    let target = OpTarget::Device(phone.id);
    let (wr, pr, phr, sr) = (&w, &path, &phone, &s);
    let send = |body: Value, ch: [u8; 32]| {
        let target = target.clone();
        async move {
            wr.op(phr, sr, ch, pr, OpCode::Attest, target, &body, false)
                .await
        }
    };
    let unchanged = || {
        let id = phone.id;
        assert_eq!(
            w.app.db(move |c| devices::get(c, &id)).unwrap().sign_pk,
            sec1(&phone.sk)
        );
    };
    // A `key_sig` by another key.
    let ch = w.app.challenge(w.acct.account_id, phone.id, Purpose::Op);
    let new = key();
    let mut b = attest_body(&w, &phone, &new, ch, &new);
    let other_sig = {
        let msg = DeviceKeyChangeMessage::new(
            DevicePublicKey::from_bytes(SignAlg::P256, &sec1(&new)).unwrap(),
            ch,
            w.acct.account_id,
            phone.id,
            DevicePublicKey::from_bytes(SignAlg::P256, &sec1(&phone.sk)).unwrap(),
        );
        sig(&key(), &msg.encode())
    };
    b["device_key"]["key_sig"] = json!(encode_b64url(&other_sig));
    send(b, ch).await.assert_error(401, "signature_invalid");
    unchanged();
    // A key another device already uses.
    let neighbour = w.seed(Platform::Linux, true);
    let ch = w.app.challenge(w.acct.account_id, phone.id, Purpose::Op);
    let r = send(
        attest_body(&w, &phone, &neighbour.sk, ch, &neighbour.sk),
        ch,
    )
    .await;
    r.assert_status(400);
    assert_eq!(b64_err_field(&r), "sign_pk");
    unchanged();
    // Not P-256.
    let ch = w.app.challenge(w.acct.account_id, phone.id, Purpose::Op);
    let mut b = attest_body(&w, &phone, &new, ch, &new);
    b["device_key"]["sign_alg"] = json!(1);
    let r = send(b, ch).await;
    r.assert_status(400);
    assert_eq!(b64_err_field(&r), "sign_alg");
    unchanged();
    // Frozen by a senior device's open revoke (review L1).
    let senior = w.seed_at(Platform::Linux, true, w.app.now() - 10 * HOUR);
    let ss = w.session(&senior);
    let sch = w.app.challenge(w.acct.account_id, senior.id, Purpose::Op);
    w.op(
        &senior,
        &ss,
        sch,
        &format!("/v1/devices/{}/revoke", phone.id),
        OpCode::RevokeDevice,
        OpTarget::Device(phone.id),
        &json!({ "auth_key": w.acct.auth_key_b64() }),
        false,
    )
    .await
    .assert_status(202);
    let ch = w.app.challenge(w.acct.account_id, phone.id, Purpose::Op);
    send(attest_body(&w, &phone, &new, ch, &new), ch)
        .await
        .assert_error(403, "device_under_revocation");
    unchanged();
    // The whole of row 69, not just the swap: a frozen device isn't attested either (round 4).
    let ch = w.app.challenge(w.acct.account_id, phone.id, Purpose::Op);
    // Evidence for the current key, made with this request's challenge: fine but for the freeze.
    let mut b = attest_body(&w, &phone, &phone.sk, ch, &phone.sk);
    b.as_object_mut().unwrap().remove("device_key");
    send(b, ch)
        .await
        .assert_error(403, "device_under_revocation");
    unchanged();
    assert!(!w.facts(phone.id).attested);
}

#[tokio::test]
async fn row_69_refuses_the_old_key_after_a_swap_and_ends_other_sessions() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let phone = w.seed(Platform::Android, false);
    let s = w.session(&phone);
    let s2 = w.session(&phone);
    let path = format!("/v1/devices/{}/attest", phone.id);
    // The key was swapped since this session opened: the old key's request is refused.
    let swapped = key();
    let (id, pk) = (phone.id, sec1(&swapped));
    w.app
        .db(move |c| devices::replace_key(c, &id, Platform::Android, SignAlg::P256, &pk));
    let ch = w.app.challenge(w.acct.account_id, phone.id, Purpose::Op);
    let new = key();
    w.op(
        &phone,
        &s,
        ch,
        &path,
        OpCode::Attest,
        OpTarget::Device(phone.id),
        &attest_body(&w, &phone, &new, ch, &new),
        false,
    )
    .await
    .assert_error(401, "signature_invalid");
    // With the registered key the replacement goes through and ends the device's other sessions.
    let now_dev = Dev {
        id: phone.id,
        sk: swapped,
        ask: phone.ask.clone(),
    };
    let ch = w.app.challenge(w.acct.account_id, phone.id, Purpose::Op);
    w.op(
        &now_dev,
        &s,
        ch,
        &path,
        OpCode::Attest,
        OpTarget::Device(phone.id),
        &attest_body(&w, &now_dev, &new, ch, &new),
        false,
    )
    .await
    .assert_status(200);
    w.app
        .req(Method::GET, "/v1/devices")
        .session(&s2)
        .send()
        .await
        .assert_status(401);
    w.app
        .req(Method::GET, "/v1/devices")
        .session(&s)
        .send()
        .await
        .assert_status(200);
}

// --- keyed enrolment with optional evidence (D92 Q-A, review L3) ---------------------------------

async fn keyed_app() -> TestApp {
    wa::trusted_ca();
    let app = TestApp::with_config(|c| {
        c.policy.android_package = Some(PKG.into());
        c.policy.android_cert_sha256 = vec![DIGEST];
    })
    .await;
    let now = app.now();
    app.db(move |c| {
        c.execute(
            "INSERT INTO android_status_cache (id, body, fetched_at, max_age_s) VALUES (1, ?1, ?2, 86400)",
            rusqlite::params![br#"{"entries":{}}"#.to_vec(), now],
        )?;
        Ok(())
    });
    app
}

#[tokio::test]
async fn keyed_enrolment_records_optional_evidence() {
    let _g = LOCK.lock().await;
    let app = keyed_app().await;
    let pki = pki();
    let mut acct = wa::signup(&app).await;
    let aid = acct.account_id();
    let id = DeviceId::random(&mut OsRng).unwrap();
    let (sk, ask) = (key(), key());
    let r = app
        .req(Method::POST, "/v1/attestation/challenge")
        .json(&json!({ "account_id": aid.to_b64url(), "device_id": id.to_b64url(), "purpose": "enrol" }))
        .send()
        .await;
    let ach = b64_32(&r.json()["challenge"]);
    let b = app
        .req(Method::POST, "/v1/enrol/begin")
        .json(&json!({
            "account_id": aid.to_b64url(),
            "auth_key": encode_b64url(acct.kit.auth_key.expose_secret()),
            "device": { "device_id": id.to_b64url(), "name": "phone", "platform": "android", "sign_alg": 2, "sign_pk": encode_b64url(&sec1(&sk)) },
            "attest_challenge": encode_b64url(&ach),
        }))
        .send()
        .await;
    b.assert_status(200);
    let b = b.json();
    assert_eq!(b64_32(&b["challenge"]), ach);
    let cred = acct.keys[0].assert(
        &b["ceremony"]["options"],
        &wa::Knobs::for_platform(Platform::Android),
    );
    wa::post_credential(&app, &b["ceremony"], cred)
        .await
        .assert_status(200);
    let am = ApprovalKeyMessage::new(
        P256PublicKey::from_sec1_uncompressed(&sec1(&ask)).unwrap(),
        ach,
        aid,
        id,
        DevicePublicKey::from_bytes(SignAlg::P256, &sec1(&sk)).unwrap(),
    )
    .encode();
    let login = DeviceLoginMessage::new(SignAlg::P256, Purpose::Enrol, ach, aid, id, None)
        .unwrap()
        .encode();
    let r = app
        .req(Method::POST, "/v1/enrol/finish")
        .json(&json!({
            "ceremony_id": b["ceremony"]["ceremony_id"],
            "challenge": encode_b64url(&ach),
            "device_sig": encode_b64url(&sig(&sk, &login)),
            "approval_key": encode_b64url(&sec1(&ask)),
            "approval_key_sig": encode_b64url(&sig(&ask, &am)),
            "approval_key_device_sig": encode_b64url(&sig(&sk, &am)),
            "attestation": {
                "format": "android-key",
                "sign_key_chain": chain(&pki, &sk, &device_kd(ach)),
                "approval_key_chain": chain(&pki, &ask, &approval_kd(ach)),
            },
        }))
        .send()
        .await;
    r.assert_status(200);
    let f = app.db(move |c| keyless::facts(c, &id));
    assert!(f.attested);
    assert_eq!(f.approval_pk.as_deref(), Some(sec1(&ask).as_slice()));
}

#[tokio::test]
async fn keyed_enrolment_refuses_an_approval_key_next_to_a_software_key() {
    let _g = LOCK.lock().await;
    let app = keyed_app().await;
    let mut acct = wa::signup(&app).await;
    let dev = TestDevice::new(Platform::Linux);
    let b = app
        .req(Method::POST, "/v1/enrol/begin")
        .json(&json!({
            "account_id": acct.account_id().to_b64url(),
            "auth_key": encode_b64url(acct.kit.auth_key.expose_secret()),
            "device": wa::device_json(&dev, "laptop"),
        }))
        .send()
        .await;
    b.assert_status(200);
    let b = b.json();
    let cred = acct.keys[0].assert(
        &b["ceremony"]["options"],
        &wa::Knobs::for_platform(Platform::Linux),
    );
    wa::post_credential(&app, &b["ceremony"], cred)
        .await
        .assert_status(200);
    let ch = b64_32(&b["challenge"]);
    let r = app
        .req(Method::POST, "/v1/enrol/finish")
        .json(&json!({
            "ceremony_id": b["ceremony"]["ceremony_id"],
            "challenge": encode_b64url(&ch),
            "device_sig": encode_b64url(&dev.sign_login(Purpose::Enrol, ch, acct.account_id(), None)),
            "approval_key": encode_b64url(&sec1(&key())),
            "approval_key_sig": encode_b64url(&[1u8; 64]),
            "approval_key_device_sig": encode_b64url(&[1u8; 64]),
        }))
        .send()
        .await;
    r.assert_error(403, "hardware_key_required");
    let did = dev.device_id;
    assert!(app.db(move |c| devices::get(c, &did)).is_none());
}

/// IP-9 review L8 (D94): on a keyed account, row 69's key swap needs the `device_key` step-up for
/// this device (as row 59); without it the key stays. Keyless accounts swap with `AuthKey` (above).
#[tokio::test]
async fn row_69_key_swap_on_a_keyed_account_needs_a_device_key_stepup() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let aid = w.acct.account_id;
    w.app
        .db(move |c| keyless::set_mode(c, &aid, Mode::Keyed, None));
    let phone = w.seed(Platform::Android, false);
    let s = w.session(&phone);
    let path = format!("/v1/devices/{}/attest", phone.id);
    let target = OpTarget::Device(phone.id);
    let key_now = || {
        let id = phone.id;
        w.app.db(move |c| devices::get(c, &id)).unwrap().sign_pk
    };
    let new = key();
    let ch = w.app.challenge(w.acct.account_id, phone.id, Purpose::Op);
    let r = w
        .op(
            &phone,
            &s,
            ch,
            &path,
            OpCode::Attest,
            target.clone(),
            &attest_body(&w, &phone, &new, ch, &new),
            false,
        )
        .await;
    r.assert_error(403, "stepup_required");
    assert_eq!(r.json()["error"]["details"]["purpose"], "device_key");
    assert_eq!(key_now(), sec1(&phone.sk));
    // A step-up for another purpose or another device doesn't count.
    w.app.grant_stepup(
        &s,
        pvault_core::device::StepUpPurpose::Revoke,
        Some(phone.id.as_bytes().to_vec()),
    );
    let other = DeviceId::random(&mut OsRng).unwrap();
    w.app.grant_stepup(
        &s,
        pvault_core::device::StepUpPurpose::DeviceKey,
        Some(other.as_bytes().to_vec()),
    );
    let ch = w.app.challenge(w.acct.account_id, phone.id, Purpose::Op);
    w.op(
        &phone,
        &s,
        ch,
        &path,
        OpCode::Attest,
        target.clone(),
        &attest_body(&w, &phone, &new, ch, &new),
        false,
    )
    .await
    .assert_error(403, "stepup_required");
    assert_eq!(key_now(), sec1(&phone.sk));
    // With the `device_key` step-up for this device the swap goes through.
    w.app.grant_stepup(
        &s,
        pvault_core::device::StepUpPurpose::DeviceKey,
        Some(phone.id.as_bytes().to_vec()),
    );
    let ch = w.app.challenge(w.acct.account_id, phone.id, Purpose::Op);
    w.op(
        &phone,
        &s,
        ch,
        &path,
        OpCode::Attest,
        target,
        &attest_body(&w, &phone, &new, ch, &new),
        false,
    )
    .await
    .assert_status(200);
    assert_eq!(key_now(), sec1(&new));
}
