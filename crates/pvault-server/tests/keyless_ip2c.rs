//! IP-2c: keyless mode (crypto §26, api.md §19): delayed actions (start, seniority, freezing, cancel,
//! the job applying them, claims), device approvals with a typed code, the keyless account policy,
//! and platform attestation end to end with a synthetic TPM (row 68 + row 69).
//!
//! The install policy is process-wide (`policy::runtime`), so every test holds [`LOCK`].

mod common;
mod signup_webauthn_support;

use common::*;
use http::Method;
use p256::ecdsa::signature::Signer;
use pvault_core::device::{
    DeviceApprovalMessage, DeviceLoginMessage, DeviceOpMessage, OpCode, OpTarget, Purpose, SignAlg,
};
use pvault_core::encoding::{AccountId, DeviceId, encode_b64url};
use pvault_core::rng::{OsRng, SecureRng};
use pvault_server::auth::session::{NewSession, absolute_expiry};
use pvault_server::db::accounts::{AccountState, DEFAULT_MP_MAX_AGE_S};
use pvault_server::db::devices::{self, DeviceRow};
use pvault_server::db::sessions::SessionKind;
use pvault_server::http::role::Platform;
use pvault_server::keyless::{self, AttestationRecord, Mode};
use pvault_server::policy::ServerPolicyConfig;
use serde_json::{Value, json};

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const HOUR: i64 = 3_600_000;

fn rand32() -> [u8; 32] {
    OsRng.array::<32>().unwrap()
}

/// A native device with a P-256 `DeviceSignKP` and an approval key.
struct Hw {
    id: DeviceId,
    sk: p256::ecdsa::SigningKey,
    pk: Vec<u8>,
    ask: p256::ecdsa::SigningKey,
    apk: Vec<u8>,
    platform: Platform,
}

fn point(sk: &p256::ecdsa::SigningKey) -> Vec<u8> {
    sk.verifying_key().to_sec1_point(false).as_bytes().to_vec()
}

impl Hw {
    fn new(platform: Platform) -> Self {
        let sk = p256::ecdsa::SigningKey::from_slice(&rand32()).unwrap();
        let ask = p256::ecdsa::SigningKey::from_slice(&rand32()).unwrap();
        Self {
            id: DeviceId::random(&mut OsRng).unwrap(),
            pk: point(&sk),
            apk: point(&ask),
            sk,
            ask,
            platform,
        }
    }

    fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let s: p256::ecdsa::Signature = self.sk.sign(msg);
        s.normalize_s().to_bytes().into()
    }

    fn approve_sign(&self, msg: &[u8]) -> [u8; 64] {
        let s: p256::ecdsa::Signature = self.ask.sign(msg);
        s.normalize_s().to_bytes().into()
    }
}

struct World {
    app: TestApp,
    acct: TestAccount,
}

fn keyless_policy() -> ServerPolicyConfig {
    ServerPolicyConfig::from_policy_toml(
        "[accounts]\nmin_security_keys = 0\n[keyless]\ndelay_default = \"24h\"\n[webauthn]\nwithout_mds = \"yubikey\"",
    )
    .unwrap()
}

async fn world() -> World {
    let app = TestApp::with_config(|c| c.policy = keyless_policy()).await;
    let writer = DeviceId::random(&mut OsRng).unwrap();
    let acct = app.seed_account("alice", writer);
    let aid = acct.account_id;
    app.db(move |c| keyless::set_mode(c, &aid, Mode::Keyless, Some(24 * 3600)));
    World { app, acct }
}

impl World {
    /// Inserts `d` (enrolled at `at`), attested, with its approval key.
    fn seed(&self, d: &Hw, at: i64, attested: bool) {
        let row = DeviceRow {
            device_id: d.id,
            account_id: self.acct.account_id,
            name: format!("dev-{}", &d.id.to_b64url()[..4]),
            platform: d.platform,
            sign_alg: SignAlg::P256,
            sign_pk: d.pk.clone(),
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
        let (id, apk) = (d.id, d.apk.clone());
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
    }

    fn session(&self, d: &Hw) -> TestSession {
        self.session_of(d, SessionKind::Mp)
    }

    fn session_of(&self, d: &Hw, kind: SessionKind) -> TestSession {
        let now = self.app.now();
        let new = NewSession {
            account_id: self.acct.account_id,
            device_id: d.id,
            kind,
            node_stable_id: PHONE.stable_id.into(),
            absolute_expires_at: absolute_expiry(kind, now, now, DEFAULT_MP_MAX_AGE_S),
            account_state: AccountState::Active,
        };
        let rng = self.app.state.rng.clone();
        let issued = self
            .app
            .db(move |c| pvault_server::auth::session::create(c, rng.as_ref(), now, &new));
        TestSession {
            session_id: issued.session_id,
            token: issued.token().to_owned(),
            kind,
            next_challenge: issued.next_challenge.challenge,
        }
    }

    /// A device-op request signed by `d` (and, with `approval`, its approval key).
    #[allow(clippy::too_many_arguments)]
    async fn op(
        &self,
        d: &Hw,
        s: &TestSession,
        method: Method,
        path: &str,
        op: OpCode,
        target: OpTarget,
        body: &Value,
        approval: bool,
    ) -> TestResponse {
        let ch = self.app.challenge(self.acct.account_id, d.id, Purpose::Op);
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
            .req(method, path)
            .session(s)
            .idem(&idem_key())
            .body(bytes.clone())
            .header("content-type", "application/json")
            .device_op_raw(&ch, &d.sign(&msg));
        if approval {
            let am = DeviceApprovalMessage::new(op, ch, self.acct.account_id, d.id, target, &bytes)
                .unwrap()
                .encode();
            r = r.header("pvault-approval-sig", &encode_b64url(&d.approve_sign(&am)));
        }
        r.send().await
    }

    fn settle(&self) {
        let p = self.app.state.config.policy.clone();
        let now = self.app.now();
        self.app
            .db(move |c| keyless::actions::settle_all(c, &p, now));
    }

    fn revoked(&self, d: &Hw) -> bool {
        let id = d.id;
        self.app
            .db(move |c| devices::get(c, &id))
            .unwrap()
            .is_revoked()
    }
}

#[tokio::test]
async fn revoke_is_delayed_seniority_decides_and_the_job_applies() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (a, b, c) = (
        Hw::new(Platform::Linux),
        Hw::new(Platform::Android),
        Hw::new(Platform::Linux),
    );
    w.seed(&a, t0 - 10 * HOUR, true);
    w.seed(&b, t0 - HOUR, true);
    w.seed(&c, t0 - 5 * HOUR, true);
    let (sa, sb, sc) = (w.session(&a), w.session(&b), w.session(&c));
    let ak = json!({ "auth_key": w.acct.auth_key_b64() });

    // The junior device starts revoking the senior one: 202, pending, nothing happens yet.
    let r = w
        .op(
            &b,
            &sb,
            Method::POST,
            &format!("/v1/devices/{}/revoke", a.id.to_b64url()),
            OpCode::RevokeDevice,
            OpTarget::Device(a.id),
            &ak,
            false,
        )
        .await;
    r.assert_status(202);
    let action = r.json()["action"].clone();
    assert_eq!(action["kind"], "revoke");
    assert_eq!(action["state"], "pending");
    assert_eq!(action["not_before"], t0 + 24 * HOUR);
    assert!(action["claim_until"].is_null());
    let aid = pvault_core::encoding::ActionId::from_b64url(action["action_id"].as_str().unwrap())
        .unwrap();
    // D89 item 1: a target enrolled before the initiator cancels the revoke of itself.
    w.op(
        &a,
        &sa,
        Method::POST,
        &format!("/v1/actions/{aid}/cancel"),
        OpCode::ActionCancel,
        OpTarget::Action(aid),
        &json!({}),
        true,
    )
    .await
    .assert_status(204);
    let r = w
        .op(
            &b,
            &sb,
            Method::POST,
            &format!("/v1/devices/{}/revoke", a.id.to_b64url()),
            OpCode::RevokeDevice,
            OpTarget::Device(a.id),
            &ak,
            false,
        )
        .await;
    r.assert_status(202);
    let aid = pvault_core::encoding::ActionId::from_b64url(
        r.json()["action"]["action_id"].as_str().unwrap(),
    )
    .unwrap();
    // A junior revoke freezes nothing: another senior device cancels it (approval signature).
    let r = w
        .op(
            &c,
            &sc,
            Method::POST,
            &format!("/v1/actions/{aid}/cancel"),
            OpCode::ActionCancel,
            OpTarget::Action(aid),
            &json!({}),
            true,
        )
        .await;
    r.assert_status(204);
    let list = w
        .app
        .req(Method::GET, "/v1/actions")
        .session(&sa)
        .send()
        .await
        .json();
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 2);
    let mut by: Vec<String> = list
        .iter()
        .map(|x| {
            assert_eq!(x["state"], "cancelled");
            assert_eq!(x["end_reason"], "cancelled");
            x["ended_by_device"].as_str().unwrap().to_owned()
        })
        .collect();
    by.sort();
    let mut want = vec![a.id.to_b64url(), c.id.to_b64url()];
    want.sort();
    assert_eq!(by, want);

    // The senior device starts revoking the junior one: the junior is frozen and can't cancel.
    let r = w
        .op(
            &a,
            &sa,
            Method::POST,
            &format!("/v1/devices/{}/revoke", b.id.to_b64url()),
            OpCode::RevokeDevice,
            OpTarget::Device(b.id),
            &ak,
            false,
        )
        .await;
    r.assert_status(202);
    let aid = pvault_core::encoding::ActionId::from_b64url(
        r.json()["action"]["action_id"].as_str().unwrap(),
    )
    .unwrap();
    w.op(
        &b,
        &sb,
        Method::POST,
        &format!("/v1/actions/{aid}/cancel"),
        OpCode::ActionCancel,
        OpTarget::Action(aid),
        &json!({}),
        true,
    )
    .await
    .assert_error(403, "device_under_revocation");
    // A second start of the same (kind, target) by the same device: 409 action_pending.
    w.op(
        &a,
        &sa,
        Method::POST,
        &format!("/v1/devices/{}/revoke", b.id.to_b64url()),
        OpCode::RevokeDevice,
        OpTarget::Device(b.id),
        &ak,
        false,
    )
    .await
    .assert_error(409, "action_pending");
    // Reminder one hour before, then applied by the job at not_before.
    w.app.advance(23 * HOUR + 1);
    w.settle();
    assert!(!w.revoked(&b));
    w.app.advance(HOUR);
    w.settle();
    assert!(w.revoked(&b));
    let list = w
        .app
        .req(Method::GET, "/v1/actions?open=1")
        .session(&w.session(&a))
        .send()
        .await
        .json();
    assert_eq!(list.as_array().unwrap().len(), 0);
    let titles: Vec<String> = w.app.db(|c| {
        let mut st = c.prepare("SELECT title FROM push_outbox ORDER BY id")?;
        let v = st
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    });
    assert!(
        titles
            .iter()
            .any(|t| t.contains("ACCOUNT CHANGE REQUESTED"))
    );
    assert!(
        titles
            .iter()
            .any(|t| t.contains("account change cancelled"))
    );
    assert!(titles.iter().any(|t| t.contains("account change soon")));
    assert!(titles.iter().any(|t| t.contains("account change applied")));
}

#[tokio::test]
async fn unattested_and_software_devices_are_not_approvers() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (a, b) = (Hw::new(Platform::Windows), Hw::new(Platform::Linux));
    w.seed(&a, t0 - 10 * HOUR, false);
    w.seed(&b, t0 - HOUR, true);
    let sa = w.session(&a);
    let ak = json!({ "auth_key": w.acct.auth_key_b64() });
    w.op(
        &a,
        &sa,
        Method::POST,
        &format!("/v1/devices/{}/revoke", b.id.to_b64url()),
        OpCode::RevokeDevice,
        OpTarget::Device(b.id),
        &ak,
        false,
    )
    .await
    .assert_error(403, "attestation_required");
    // stepup/begin on a keyless account: no keys.
    w.app
        .req(Method::POST, "/v1/stepup/begin")
        .session(&sa)
        .json(&json!({ "purpose": "policy" }))
        .send()
        .await
        .assert_error(409, "keyless_account");
}

#[tokio::test]
async fn reanchor_claim_waits_for_not_before() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let a = Hw::new(Platform::Linux);
    w.seed(&a, t0 - HOUR, true);
    let sa = w.session(&a);
    let vault = pvault_core::encoding::VaultId::random(&mut OsRng).unwrap();
    let body = json!({ "auth_key": w.acct.auth_key_b64(), "vault_id": vault.to_b64url() });
    let r = w
        .op(
            &a,
            &sa,
            Method::POST,
            "/v1/account/reanchor",
            OpCode::Reanchor,
            OpTarget::Vault(vault),
            &body,
            false,
        )
        .await;
    r.assert_status(202);
    let action = r.json()["action"].clone();
    assert_eq!(action["claim_until"], t0 + 24 * HOUR + 72 * HOUR);
    let id = action["action_id"].as_str().unwrap().to_owned();
    let fin = json!({ "auth_key": w.acct.auth_key_b64(), "vault_id": vault.to_b64url(), "action_id": id });
    w.op(
        &a,
        &sa,
        Method::POST,
        "/v1/account/reanchor",
        OpCode::Reanchor,
        OpTarget::Vault(vault),
        &fin,
        false,
    )
    .await
    .assert_error(409, "action_not_ready");
    w.app.advance(24 * HOUR);
    let sa = w.session(&a);
    let r = w
        .op(
            &a,
            &sa,
            Method::POST,
            "/v1/account/reanchor",
            OpCode::Reanchor,
            OpTarget::Vault(vault),
            &fin,
            false,
        )
        .await;
    r.assert_status(200);
    // Finished: a second claim is refused.
    w.op(
        &a,
        &sa,
        Method::POST,
        "/v1/account/reanchor",
        OpCode::Reanchor,
        OpTarget::Vault(vault),
        &fin,
        false,
    )
    .await
    .assert_error(409, "action_cancelled");
}

#[tokio::test]
async fn keyless_policy_raise_is_immediate_lower_is_delayed() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let a = Hw::new(Platform::Linux);
    w.seed(&a, t0 - HOUR, true);
    let sa = w.session(&a);
    let ak = w.acct.auth_key_b64();
    let r = w
        .op(
            &a,
            &sa,
            Method::POST,
            "/v1/account/policy",
            OpCode::AccountPolicy,
            OpTarget::None,
            &json!({ "auth_key": ak, "action_delay_s": 48 * 3600 }),
            false,
        )
        .await;
    r.assert_status(200);
    assert_eq!(r.json()["action_delay_s"], 48 * 3600);
    let r = w
        .op(
            &a,
            &sa,
            Method::POST,
            "/v1/account/policy",
            OpCode::AccountPolicy,
            OpTarget::None,
            &json!({ "auth_key": ak, "action_delay_s": 2 * 3600 }),
            false,
        )
        .await;
    r.assert_status(202);
    // Under the current (raised) delay.
    assert_eq!(r.json()["action"]["not_before"], t0 + 48 * HOUR);
    // Below the server's minimum: refused.
    w.op(
        &a,
        &sa,
        Method::POST,
        "/v1/account/policy",
        OpCode::AccountPolicy,
        OpTarget::None,
        &json!({ "auth_key": ak, "action_delay_s": 60 }),
        false,
    )
    .await
    .assert_error(400, "bad_request");
    w.app.advance(48 * HOUR);
    w.settle();
    let s = w
        .app
        .req(Method::GET, "/v1/session")
        .session(&w.session(&a))
        .send()
        .await
        .json();
    assert_eq!(s["action_delay_s"], 2 * 3600);
    assert_eq!(s["account_mode"], "keyless");
}

fn dl_sig(d: &Hw, purpose: Purpose, ch: [u8; 32], account: AccountId) -> [u8; 64] {
    let msg = DeviceLoginMessage::new(SignAlg::P256, purpose, ch, account, d.id, None)
        .unwrap()
        .encode();
    d.sign(&msg)
}

#[tokio::test]
async fn enrolment_needs_a_typed_code_approval() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let a = Hw::new(Platform::Linux);
    w.seed(&a, t0 - HOUR, true);
    let sa = w.session(&a);
    // A new Windows device (sign-in only without attestation, D84) asks to enrol.
    let n = Hw::new(Platform::Windows);
    let begin = |name: &str| {
        json!({
            "account_id": w.acct.account_id.to_b64url(),
            "auth_key": w.acct.auth_key_b64(),
            "device": { "device_id": n.id.to_b64url(), "name": name, "platform": "windows", "sign_alg": 2, "sign_pk": encode_b64url(&n.pk) },
        })
    };
    let r = w
        .app
        .req(Method::POST, "/v1/enrol/begin")
        .json(&begin("new pc"))
        .send()
        .await;
    r.assert_status(200);
    let j = r.json();
    assert!(j.get("ceremony").is_none());
    let ap = j["approval"].clone();
    let code = ap["code"].as_str().unwrap().to_owned();
    let approval_id =
        pvault_core::encoding::ApprovalId::from_b64url(ap["approval_id"].as_str().unwrap())
            .unwrap();
    let ch =
        pvault_core::encoding::decode_b64url_array::<32>(j["challenge"].as_str().unwrap()).unwrap();
    // The new side polls with its challenge; a wrong challenge answers 404.
    let poll = |c: [u8; 32]| {
        w.app
            .req(Method::GET, &format!("/v1/approvals/{approval_id}/state"))
            .header("pvault-approval-challenge", &encode_b64url(&c))
    };
    assert_eq!(poll(ch).send().await.json()["state"], "waiting");
    poll([0; 32]).send().await.assert_status(404);
    // The approver sees it (never the code) and approves with the typed code.
    let list = w
        .app
        .req(Method::GET, "/v1/approvals")
        .session(&sa)
        .send()
        .await
        .json();
    assert_eq!(list[0]["device"]["platform"], "windows");
    assert!(list[0].get("code").is_none());
    // IP-9 weakness 4 (D97): both sides on the same node, which an enrolled device knows.
    assert_eq!(list[0]["viewer_peer"], list[0]["peer"]);
    assert_eq!(list[0]["same_peer"], true);
    assert_eq!(list[0]["peer_known"], true);
    let wrong = json!({ "code": "00000000" });
    w.op(
        &a,
        &sa,
        Method::POST,
        &format!("/v1/approvals/{approval_id}/approve"),
        OpCode::ApprovalApprove,
        OpTarget::Approval(approval_id),
        &wrong,
        true,
    )
    .await
    .assert_error(422, "approval_code_invalid");
    let right = json!({ "code": code });
    w.op(
        &a,
        &sa,
        Method::POST,
        &format!("/v1/approvals/{approval_id}/approve"),
        OpCode::ApprovalApprove,
        OpTarget::Approval(approval_id),
        &right,
        true,
    )
    .await
    .assert_status(204);
    assert_eq!(poll(ch).send().await.json()["state"], "approved");
    // The reserved challenge can't be used for anything else (a plain consume burns it is tested
    // implicitly by the finish below succeeding only with the approval).
    let am = pvault_core::device::ApprovalKeyMessage::new(
        pvault_core::device::P256PublicKey::from_sec1_uncompressed(&n.apk).unwrap(),
        ch,
        w.acct.account_id,
        n.id,
        pvault_core::device::DevicePublicKey::from_bytes(SignAlg::P256, &n.pk).unwrap(),
    )
    .encode();
    let fin = json!({
        "approval_id": approval_id.to_b64url(),
        "challenge": encode_b64url(&ch),
        "device_sig": encode_b64url(&dl_sig(&n, Purpose::Enrol, ch, w.acct.account_id)),
        "approval_key": encode_b64url(&n.apk),
        "approval_key_sig": encode_b64url(&n.approve_sign(&am)),
        "approval_key_device_sig": encode_b64url(&n.sign(&am)),
    });
    let r = w
        .app
        .req(Method::POST, "/v1/enrol/finish")
        .json(&fin)
        .send()
        .await;
    r.assert_status(200);
    assert!(r.json()["session"]["token"].is_string());
    // Used: a replay fails.
    w.app
        .req(Method::POST, "/v1/enrol/finish")
        .json(&fin)
        .send()
        .await
        .assert_status(401);
    // The new device is sign-in only: no approver rights.
    let id = n.id;
    let f = w.app.db(move |c| keyless::facts(c, &id));
    assert!(!f.attested);
    assert!(f.approval_pk.is_some());
}

#[tokio::test]
async fn three_wrong_codes_deny_and_deny_needs_no_factor() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let a = Hw::new(Platform::Linux);
    w.seed(&a, w.app.now() - HOUR, true);
    let sa = w.session(&a);
    let n = Hw::new(Platform::Windows);
    let begin = json!({
        "account_id": w.acct.account_id.to_b64url(),
        "auth_key": w.acct.auth_key_b64(),
        "device": { "device_id": n.id.to_b64url(), "name": "x", "platform": "windows", "sign_alg": 2, "sign_pk": encode_b64url(&n.pk) },
    });
    let j = w
        .app
        .req(Method::POST, "/v1/enrol/begin")
        .json(&begin)
        .send()
        .await
        .json();
    let approval_id = pvault_core::encoding::ApprovalId::from_b64url(
        j["approval"]["approval_id"].as_str().unwrap(),
    )
    .unwrap();
    for _ in 0..3 {
        w.op(
            &a,
            &sa,
            Method::POST,
            &format!("/v1/approvals/{approval_id}/approve"),
            OpCode::ApprovalApprove,
            OpTarget::Approval(approval_id),
            &json!({ "code": "11111111" }),
            true,
        )
        .await
        .assert_error(422, "approval_code_invalid");
    }
    w.op(
        &a,
        &sa,
        Method::POST,
        &format!("/v1/approvals/{approval_id}/approve"),
        OpCode::ApprovalApprove,
        OpTarget::Approval(approval_id),
        &json!({ "code": j["approval"]["code"] }),
        true,
    )
    .await
    .assert_error(403, "approval_denied");
    // A new approval, denied by a click.
    let n2 = Hw::new(Platform::Windows);
    let mut begin2 = begin.clone();
    begin2["device"]["device_id"] = json!(n2.id.to_b64url());
    begin2["device"]["sign_pk"] = json!(encode_b64url(&n2.pk));
    let j = w
        .app
        .req(Method::POST, "/v1/enrol/begin")
        .json(&begin2)
        .send()
        .await
        .json();
    let id2 = pvault_core::encoding::ApprovalId::from_b64url(
        j["approval"]["approval_id"].as_str().unwrap(),
    )
    .unwrap();
    w.op(
        &a,
        &sa,
        Method::POST,
        &format!("/v1/approvals/{id2}/deny"),
        OpCode::ApprovalDeny,
        OpTarget::Approval(id2),
        &json!({}),
        false,
    )
    .await
    .assert_status(204);
}

#[tokio::test]
async fn keyless_enrolment_needs_an_allowed_source_with_gate_none() {
    let _g = LOCK.lock().await;
    let mut p = ServerPolicyConfig::from_policy_toml(
        "[accounts]\nmin_security_keys = 0\n[gate]\nmode = \"none\"\nsources = [\"10.8.0.0/24\"]",
    )
    .unwrap();
    p.present = true;
    let mut app = TestApp::with_config(|c| c.policy = p.clone()).await;
    app.state.gate = std::sync::Arc::new(pvault_server::gate::Gate::new_none(
        pvault_server::gate::NoneGate {
            sources: p.gate_sources.clone(),
            binding: p.peer_binding,
        },
        app.clock.clone(),
    ));
    // Sources configured: a request from outside them is stopped by the gate itself.
    app.api = pvault_server::app::api_router(app.state.clone());
    let writer = DeviceId::random(&mut OsRng).unwrap();
    let acct = app.seed_account("alice", writer);
    let aid = acct.account_id;
    app.db(move |c| keyless::set_mode(c, &aid, Mode::Keyless, Some(86_400)));
    let n = Hw::new(Platform::Windows);
    let begin = json!({
        "account_id": acct.account_id.to_b64url(),
        "auth_key": acct.auth_key_b64(),
        "device": { "device_id": n.id.to_b64url(), "name": "x", "platform": "windows", "sign_alg": 2, "sign_pk": encode_b64url(&n.pk) },
    });
    app.req(Method::POST, "/v1/enrol/begin")
        .peer(Some("10.9.0.1"))
        .json(&begin)
        .send()
        .await
        .assert_error(403, "gate_denied");
    let r = app
        .req(Method::POST, "/v1/enrol/begin")
        .peer(Some("10.8.0.7"))
        .json(&begin)
        .send()
        .await;
    r.assert_status(200);
    assert!(r.json()["approval"]["code"].is_string());
    // A software (Ed25519) native device can't enrol on a keyless account.
    let soft = TestDevice::new(Platform::Linux);
    let b2 = json!({
        "account_id": acct.account_id.to_b64url(),
        "auth_key": acct.auth_key_b64(),
        "device": { "device_id": soft.device_id.to_b64url(), "name": "y", "platform": "linux", "sign_alg": 1, "sign_pk": encode_b64url(&soft.sign_pk) },
    });
    app.req(Method::POST, "/v1/enrol/begin")
        .peer(Some("10.8.0.8"))
        .json(&b2)
        .send()
        .await
        .assert_error(403, "hardware_key_required");
}

/// Keyless restore (api.md §19.1 row 27, orchestrator gap 1): `{auth_key}` alone on `account/commit`
/// starts the `restore` claim action, only while `restore_pending` is set and no recovery is open.
#[tokio::test]
async fn keyless_restore_starts_a_claim_action() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let a = Hw::new(Platform::Linux);
    w.seed(&a, t0 - 10 * HOUR, true);
    let sa = w.session(&a);
    let ak = json!({ "auth_key": w.acct.auth_key_b64() });
    // No restore pending: nothing to start.
    w.op(
        &a,
        &sa,
        Method::POST,
        "/v1/account/commit",
        OpCode::AccountCommit,
        OpTarget::None,
        &ak,
        false,
    )
    .await
    .assert_error(403, "forbidden");
    w.app.db(|c| {
        pvault_server::db::meta::set(
            c,
            pvault_server::db::meta::RESTORE_PENDING,
            br#"{"restored_at":1,"backup_ts":1}"#,
        )
    });
    let r = w
        .op(
            &a,
            &sa,
            Method::POST,
            "/v1/account/commit",
            OpCode::AccountCommit,
            OpTarget::None,
            &ak,
            false,
        )
        .await;
    r.assert_status(202);
    let action = r.json()["action"].clone();
    assert_eq!(action["kind"], "restore");
    assert!(!action["claim_until"].is_null());
}

// --- Synthetic TPM end to end (rows 68 + 69, crypto §26.11) ------------------------------------------
//
// An emulated TPM written from TPM 2.0 Part 1 §24 / Part 3 TPM2_ActivateCredential, independently of
// the server's MakeCredential: EK (ECC P-256 storage key) with a certificate from a test root, a
// restricted ECDSA AK, ActivateCredential with the EK private key, and TPM2_Certify of the device's
// sign and approval keys by the AK.

mod tpm_emu {
    use p256::ecdsa::signature::Signer;
    use pvault_server::attest::tpm::{credential, wire};
    use sha2::{Digest, Sha256};
    use std::time::{Duration, SystemTime};
    use x509_cert::builder::profile::BuilderProfile;
    use x509_cert::builder::{Builder, CertificateBuilder};
    use x509_cert::certificate::TbsCertificate;
    use x509_cert::der::Encode;
    use x509_cert::ext::pkix::BasicConstraints;
    use x509_cert::ext::{Extension, ToExtension};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
    use x509_cert::time::{Time, Validity};

    pub fn b2(v: &[u8]) -> Vec<u8> {
        let mut o = u16::try_from(v.len()).unwrap().to_be_bytes().to_vec();
        o.extend(v);
        o
    }

    fn take2(b: &mut &[u8]) -> Vec<u8> {
        let n = usize::from(u16::from_be_bytes([b[0], b[1]]));
        let v = b[2..2 + n].to_vec();
        *b = &b[2 + n..];
        v
    }

    /// `TPMT_PUBLIC`, ECC P-256, empty `authPolicy`.
    pub fn ecc_public(attrs: u32, storage: bool, sec1: &[u8]) -> Vec<u8> {
        ecc_public_with_policy(attrs, storage, sec1, &[])
    }

    /// `TPMT_PUBLIC`, ECC P-256, with `authPolicy`.
    pub fn ecc_public_with_policy(
        attrs: u32,
        storage: bool,
        sec1: &[u8],
        auth_policy: &[u8],
    ) -> Vec<u8> {
        let mut o = Vec::new();
        o.extend(wire::ALG_ECC.to_be_bytes());
        o.extend(wire::ALG_SHA256.to_be_bytes());
        o.extend(attrs.to_be_bytes());
        o.extend(b2(auth_policy));
        if storage {
            o.extend(wire::ALG_AES.to_be_bytes());
            o.extend(128u16.to_be_bytes());
            o.extend(wire::ALG_CFB.to_be_bytes());
            o.extend(wire::ALG_NULL.to_be_bytes());
        } else {
            o.extend(wire::ALG_NULL.to_be_bytes());
            o.extend(wire::ALG_ECDSA.to_be_bytes());
            o.extend(wire::ALG_SHA256.to_be_bytes());
        }
        o.extend(wire::ECC_NIST_P256.to_be_bytes());
        o.extend(wire::ALG_NULL.to_be_bytes());
        o.extend(b2(&sec1[1..33]));
        o.extend(b2(&sec1[33..65]));
        o
    }

    pub fn name(area: &[u8]) -> Vec<u8> {
        let mut n = wire::ALG_SHA256.to_be_bytes().to_vec();
        n.extend(Sha256::digest(area));
        n
    }

    struct Prof {
        issuer: Name,
        subject: Name,
        ca: bool,
    }

    impl BuilderProfile for Prof {
        fn get_issuer(&self, _subject: &Name) -> Name {
            self.issuer.clone()
        }
        fn get_subject(&self) -> Name {
            self.subject.clone()
        }
        fn build_extensions(
            &self,
            _spk: SubjectPublicKeyInfoRef<'_>,
            _issuer_spk: SubjectPublicKeyInfoRef<'_>,
            tbs: &TbsCertificate,
        ) -> x509_cert::builder::Result<Vec<Extension>> {
            let mut v: Vec<Extension> = Vec::new();
            let bc = BasicConstraints {
                ca: self.ca,
                path_len_constraint: None,
            };
            v.push((&bc).to_extension(tbs.subject(), &v)?);
            Ok(v)
        }
    }

    fn cert(
        p: Prof,
        subject: &p256::ecdsa::VerifyingKey,
        signer: &p256::ecdsa::SigningKey,
        serial: u8,
    ) -> Vec<u8> {
        let spki = SubjectPublicKeyInfoOwned::from_key(subject).unwrap();
        let validity = Validity::new(
            Time::try_from(SystemTime::now() - Duration::from_secs(86_400)).unwrap(),
            Time::try_from(SystemTime::now() + Duration::from_secs(3650 * 86_400)).unwrap(),
        );
        CertificateBuilder::new(p, SerialNumber::new(&[serial]).unwrap(), validity, spki)
            .unwrap()
            .build::<_, p256::ecdsa::DerSignature>(signer)
            .unwrap()
            .to_der()
            .unwrap()
    }

    pub struct Tpm {
        pub ek: p256::SecretKey,
        pub ek_area: Vec<u8>,
        pub ek_cert: Vec<u8>,
        pub root_der: Vec<u8>,
        pub ak: p256::ecdsa::SigningKey,
        pub ak_area: Vec<u8>,
    }

    impl Tpm {
        pub fn new() -> Self {
            let rnd = || p256::ecdsa::SigningKey::from_slice(&super::rand32()).unwrap();
            let root = rnd();
            let ek_sk = rnd();
            let ek = p256::SecretKey::from_slice(&ek_sk.to_bytes()).unwrap();
            let ek_pt = super::point(&ek_sk);
            use wire::attr::*;
            let ek_area = ecc_public(
                FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | RESTRICTED | DECRYPT,
                true,
                &ek_pt,
            );
            let rn: Name = "CN=Test TPM Vendor Root,O=pvault tests".parse().unwrap();
            let root_der = cert(
                Prof {
                    issuer: rn.clone(),
                    subject: rn.clone(),
                    ca: true,
                },
                root.verifying_key(),
                &root,
                1,
            );
            let ek_cert = cert(
                Prof {
                    issuer: rn,
                    subject: "CN=test EK".parse().unwrap(),
                    ca: false,
                },
                ek_sk.verifying_key(),
                &root,
                2,
            );
            let ak = rnd();
            let ak_area = ecc_public(
                FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | RESTRICTED | SIGN,
                false,
                &super::point(&ak),
            );
            Self {
                ek,
                ek_area,
                ek_cert,
                root_der,
                ak,
                ak_area,
            }
        }

        /// TPM2_ActivateCredential (Part 3 §12.5; Part 1 §24.4–24.6, ECC secret sharing via KDFe).
        pub fn activate(&self, credential_blob: &[u8], encrypted_secret: &[u8]) -> Vec<u8> {
            // encrypted_secret = TPM2B ‖ TPMS_ECC_POINT (x, y).
            let mut es = &encrypted_secret[2..];
            let (x, y) = (take2(&mut es), take2(&mut es));
            let mut sec1 = vec![4u8];
            sec1.extend(&x);
            sec1.extend(&y);
            let eph = p256::PublicKey::from_sec1_bytes(&sec1).unwrap();
            let z = p256::ecdh::diffie_hellman(self.ek.to_nonzero_scalar(), eph.as_affine());
            let ek_pt = {
                use p256::elliptic_curve::sec1::ToSec1Point;
                self.ek.public_key().to_sec1_point(false)
            };
            let seed = credential::kdfe_sha256_256(
                z.raw_secret_bytes(),
                "IDENTITY",
                &x,
                &ek_pt.as_bytes()[1..33],
            );
            let ak_name = name(&self.ak_area);
            // credential_blob = TPM2B_ID_OBJECT { integrityHMAC: TPM2B_DIGEST, encIdentity }.
            let mut cb = &credential_blob[2..];
            let integrity = take2(&mut cb);
            let enc_identity = cb.to_vec();
            let hmac_key = credential::kdfa_sha256(&seed, "INTEGRITY", &[], &[], 256).unwrap();
            use hmac::{KeyInit, Mac};
            let mut m = <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(&hmac_key).unwrap();
            m.update(&enc_identity);
            m.update(&ak_name);
            m.verify_slice(&integrity).expect("integrity HMAC");
            let sym = credential::kdfa_sha256(&seed, "STORAGE", &ak_name, &[], 128).unwrap();
            let mut buf = enc_identity;
            use aes::cipher::KeyIvInit;
            cfb_mode::Decryptor::<aes::Aes128>::new_from_slices(&sym, &[0u8; 16])
                .unwrap()
                .decrypt(&mut buf);
            let mut d = buf.as_slice();
            take2(&mut d)
        }

        /// TPM2_Certify of `area` by the AK with `extraData` = `challenge`: (certify_info, signature).
        pub fn certify(&self, area: &[u8], challenge: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
            let mut a = Vec::new();
            a.extend(wire::TPM_GENERATED.to_be_bytes());
            a.extend(wire::ST_ATTEST_CERTIFY.to_be_bytes());
            a.extend(b2(&name(&self.ak_area)));
            a.extend(b2(challenge));
            a.extend(123_456u64.to_be_bytes());
            a.extend(1u32.to_be_bytes());
            a.extend(0u32.to_be_bytes());
            a.push(1);
            a.extend(0x0001_0002_0003_0004u64.to_be_bytes());
            a.extend(b2(&name(area)));
            a.extend(b2(&name(area)));
            let s: p256::ecdsa::Signature = self.ak.sign(&a);
            let s = s.normalize_s();
            let rs = s.to_bytes();
            let mut sig = Vec::new();
            sig.extend(wire::ALG_ECDSA.to_be_bytes());
            sig.extend(wire::ALG_SHA256.to_be_bytes());
            sig.extend(b2(&rs[..32]));
            sig.extend(b2(&rs[32..]));
            (a, sig)
        }
    }
}

/// Audit run 2, D105 (k) (crypto §26.11): the AK and the certified keys have no policy. The accept
/// vectors are the attribute sets of the clients' templates (the Linux daemon's AK from
/// `tss_esapi::abstraction::ak`, its device key and its approval key, all with an empty
/// `authPolicy`); the refuse vectors add `adminWithPolicy`, a 32-byte `authPolicy`, or both.
#[test]
fn audit2_tpm_public_areas_with_a_policy_are_refused() {
    use pvault_server::attest::tpm::wire::attr::*;
    use pvault_server::attest::tpm::{self, TpmError};
    const NO_DA: u32 = 1 << 10;
    let t = tpm_emu::Tpm::new();
    let policy = [0x5a_u8; 32];
    let with_policy: [(u32, &[u8]); 3] = [
        (ADMIN_WITH_POLICY, &[]),
        (0, &policy),
        (ADMIN_WITH_POLICY, &policy),
    ];

    // The AK.
    let ak_attrs =
        FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | USER_WITH_AUTH | RESTRICTED | SIGN;
    let ak_pt = point(&t.ak);
    assert!(tpm::check_ak(&tpm_emu::ecc_public(ak_attrs, false, &ak_pt)).is_ok());
    for (extra, pol) in with_policy {
        let area = tpm_emu::ecc_public_with_policy(ak_attrs | extra, false, &ak_pt, pol);
        assert_eq!(
            tpm::check_ak(&area).err(),
            Some(TpmError::AkAttributes),
            "AK with attributes +{extra:#x} and a {} B policy",
            pol.len()
        );
    }

    // A certified key (the approval key's rule: `userWithAuth` required).
    let ak = tpm::check_ak(&t.ak_area).unwrap();
    let ch = rand32();
    let pt = point(&p256::ecdsa::SigningKey::from_slice(&rand32()).unwrap());
    let certified = |area: &[u8]| {
        let (info, sig) = t.certify(area, &ch);
        tpm::check_certified(&ak, area, &info, &sig, &ch, &pt, true)
    };
    let approval = FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | USER_WITH_AUTH | SIGN;
    let device = approval | NO_DA;
    for attrs in [approval, device] {
        assert_eq!(certified(&tpm_emu::ecc_public(attrs, false, &pt)), Ok(()));
        for (extra, pol) in with_policy {
            let area = tpm_emu::ecc_public_with_policy(attrs | extra, false, &pt, pol);
            assert_eq!(
                certified(&area),
                Err(TpmError::KeyAttributes),
                "key {attrs:#x} +{extra:#x} with a {} B policy",
                pol.len()
            );
        }
    }

    // The EK keeps its policy (the standard EK template has one): the rule is not for it.
    let ek_pt = point(&p256::ecdsa::SigningKey::from_slice(&rand32()).unwrap());
    let ek = tpm_emu::ecc_public_with_policy(
        FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | ADMIN_WITH_POLICY | RESTRICTED | DECRYPT,
        true,
        &ek_pt,
        &policy,
    );
    assert!(tpm::check_ek(&ek).is_ok());
}

#[tokio::test]
async fn tpm_attestation_end_to_end() {
    use pvault_server::attest::tpm::wire::attr::*;
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let d = Hw::new(Platform::Linux);
    w.seed(&d, t0 - HOUR, false);
    let s = w.session(&d);
    let tpm = tpm_emu::Tpm::new();
    pvault_server::attest::tpm_roots::trust_test_root(&tpm.root_der);
    assert!(
        !w.app
            .db({
                let id = d.id;
                move |c| keyless::facts(c, &id)
            })
            .attested
    );

    // Row 68: begin, bound to this device's op challenge.
    let ch = w.app.challenge(w.acct.account_id, d.id, Purpose::Op);
    let begin_for = |ch: [u8; 32]| {
        json!({
            "account_id": w.acct.account_id.to_b64url(),
            "device_id": d.id.to_b64url(),
            "context_challenge": encode_b64url(&ch),
            "ek_cert": encode_b64url(&tpm.ek_cert),
            "ek_pub": encode_b64url(&tpm.ek_area),
            "ak_public": encode_b64url(&tpm.ak_area),
        })
    };
    let begin = begin_for(ch);
    // D90 (rows 68/69 strict): an `op` context needs a session of this very device.
    w.app
        .req(Method::POST, "/v1/attestation/tpm/begin")
        .json(&begin)
        .send()
        .await
        .assert_error(401, "signature_invalid");
    let other = Hw::new(Platform::Linux);
    w.seed(&other, t0 - HOUR, false);
    let os = w.session(&other);
    w.app
        .req(Method::POST, "/v1/attestation/tpm/begin")
        .session(&os)
        .json(&begin)
        .send()
        .await
        .assert_error(401, "signature_invalid");
    let r = w
        .app
        .req(Method::POST, "/v1/attestation/tpm/begin")
        .session(&s)
        .json(&begin)
        .send()
        .await;
    r.assert_status(200);
    let act = r.json();
    let dec = |k: &str| pvault_core::encoding::decode_b64url(act[k].as_str().unwrap()).unwrap();
    let secret = tpm.activate(&dec("credential_blob"), &dec("encrypted_secret"));
    assert_eq!(secret.len(), 32);
    let att_ch: [u8; 32] = dec("attestation_challenge").try_into().unwrap();

    // Both keys as TPM keys, certified by the AK.
    let key_attrs = FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | SIGN | USER_WITH_AUTH;
    let sign_area = tpm_emu::ecc_public(key_attrs, false, &d.pk);
    let apk_area = tpm_emu::ecc_public(key_attrs, false, &d.apk);
    let certified = |area: &Vec<u8>| {
        let (info, sig) = tpm.certify(area, &att_ch);
        json!({ "public_area": encode_b64url(area), "certify_info": encode_b64url(&info), "signature": encode_b64url(&sig) })
    };
    let evidence = |secret: &[u8]| {
        json!({
            "format": "tpm",
            "attestation_id": act["attestation_id"],
            "activation_secret": encode_b64url(secret),
            "ek_cert": encode_b64url(&tpm.ek_cert),
            "sign_key": certified(&sign_area),
            "approval_key": certified(&apk_area),
        })
    };
    let attest = |body: Value, ch: [u8; 32]| {
        let bytes = serde_json::to_vec(&body).unwrap();
        let msg = DeviceOpMessage::new(
            SignAlg::P256,
            OpCode::Attest,
            ch,
            w.acct.account_id,
            d.id,
            OpTarget::Device(d.id),
            &bytes,
        )
        .unwrap()
        .encode();
        w.app
            .req(
                Method::POST,
                &format!("/v1/devices/{}/attest", d.id.to_b64url()),
            )
            .session(&s)
            .idem(&idem_key())
            .body(bytes)
            .header("content-type", "application/json")
            .device_op_raw(&ch, &d.sign(&msg))
    };
    // A wrong activation secret: refused (only the TPM holding the EK can recover it).
    let ak = w.acct.auth_key_b64();
    let ch1 = w.app.challenge(w.acct.account_id, d.id, Purpose::Op);
    attest(
        json!({ "auth_key": ak, "attestation": evidence(&[0u8; 32]) }),
        ch1,
    )
    .send()
    .await
    .assert_error(422, "attestation_invalid");
    // Row 69: the real evidence (a fresh op challenge; the activation session is still unused).
    let ch2 = w.app.challenge(w.acct.account_id, d.id, Purpose::Op);
    let r = attest(
        json!({ "auth_key": ak, "attestation": evidence(&secret) }),
        ch2,
    )
    .send()
    .await;
    r.assert_status(200);
    // D99: the reply names the registered approval key by its SHA-256.
    {
        use sha2::{Digest, Sha256};
        let body = r.json();
        assert_eq!(body["approval_key"], true);
        assert_eq!(
            body["approval_pk_sha256"],
            encode_b64url(&Sha256::digest(&d.apk))
        );
    }
    let f = w.app.db({
        let id = d.id;
        move |c| keyless::facts(c, &id)
    });
    assert!(f.attested);
    // The context was burnt at finish: it can't start another activation.
    w.app
        .req(Method::POST, "/v1/attestation/tpm/begin")
        .session(&s)
        .json(&begin)
        .send()
        .await
        .assert_error(401, "signature_invalid");
    // No CRL/OCSP source in the test certificates: recorded as unchecked (D87).
    let (fmt, rev): (String, Option<String>) = w.app.db({
        let id = d.id;
        move |c| {
            Ok(c.query_row(
                "SELECT attestation_format, attestation_revocation FROM devices WHERE device_id = ?1",
                [&id.as_bytes()[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        }
    });
    assert_eq!(fmt, "tpm");
    assert_eq!(rev.as_deref(), Some("unchecked"));
    // The activation is single use.
    let ch3 = w.app.challenge(w.acct.account_id, d.id, Purpose::Op);
    attest(
        json!({ "auth_key": ak, "attestation": evidence(&secret) }),
        ch3,
    )
    .send()
    .await
    .assert_error(422, "attestation_invalid");

    // D90: row 69 re-checks the context at finish. A context spent elsewhere between begin and
    // finish (here: burnt directly) makes otherwise valid evidence fail with `tpm_context`.
    let ctx2 = w.app.challenge(w.acct.account_id, d.id, Purpose::Op);
    let r = w
        .app
        .req(Method::POST, "/v1/attestation/tpm/begin")
        .session(&s)
        .json(&begin_for(ctx2))
        .send()
        .await;
    r.assert_status(200);
    let act2 = r.json();
    let dec2 = |k: &str| pvault_core::encoding::decode_b64url(act2[k].as_str().unwrap()).unwrap();
    let secret2 = tpm.activate(&dec2("credential_blob"), &dec2("encrypted_secret"));
    let att_ch2: [u8; 32] = dec2("attestation_challenge").try_into().unwrap();
    let certified2 = |area: &Vec<u8>| {
        let (info, sig) = tpm.certify(area, &att_ch2);
        json!({ "public_area": encode_b64url(area), "certify_info": encode_b64url(&info), "signature": encode_b64url(&sig) })
    };
    let evidence2 = json!({
        "format": "tpm",
        "attestation_id": act2["attestation_id"],
        "activation_secret": encode_b64url(&secret2),
        "ek_cert": encode_b64url(&tpm.ek_cert),
        "sign_key": certified2(&sign_area),
        "approval_key": certified2(&apk_area),
    });
    assert!(
        w.app
            .db(move |c| pvault_server::db::challenges::mark_used(c, &ctx2, t0))
    );
    let ch5 = w.app.challenge(w.acct.account_id, d.id, Purpose::Op);
    let r = attest(json!({ "auth_key": ak, "attestation": evidence2 }), ch5)
        .send()
        .await;
    r.assert_error(422, "attestation_invalid");
    assert_eq!(r.json()["error"]["details"]["reason"], "tpm_context");
}

/// Row 26 with `params_hash` starts the `policy` claim action; its summary carries the hash.
#[tokio::test]
async fn policy_params_hash_starts_a_claim() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let a = Hw::new(Platform::Linux);
    w.seed(&a, t0 - 10 * HOUR, true);
    let sa = w.session(&a);
    let h = encode_b64url(&[0x5A; 32]);
    let both = json!({ "auth_key": w.acct.auth_key_b64(), "params_hash": h, "mp_max_age_s": 7200 });
    w.op(
        &a,
        &sa,
        Method::POST,
        "/v1/account/policy",
        OpCode::AccountPolicy,
        OpTarget::ParamsHash([0x5A; 32]),
        &both,
        false,
    )
    .await
    .assert_error(400, "bad_request");
    let body = json!({ "auth_key": w.acct.auth_key_b64(), "params_hash": h });
    let r = w
        .op(
            &a,
            &sa,
            Method::POST,
            "/v1/account/policy",
            OpCode::AccountPolicy,
            OpTarget::ParamsHash([0x5A; 32]),
            &body,
            false,
        )
        .await;
    r.assert_status(202);
    let act = r.json()["action"].clone();
    assert_eq!(act["kind"], "policy");
    assert_eq!(act["summary"]["params_hash"], h);
    assert!(!act["claim_until"].is_null());
    // GET /v1/sync carries the open actions (and approvals) on a keyless account.
    let sy = w
        .app
        .req(Method::GET, "/v1/sync?account_after=0&events_after=0")
        .session(&sa)
        .send()
        .await;
    sy.assert_status(200);
    let sy = sy.json();
    assert_eq!(sy["account"]["actions"][0]["kind"], "policy");
    assert!(sy["account"]["approvals"].as_array().unwrap().is_empty());
    // Ready after the delay; the job never applies a claim.
    w.app.advance(24 * HOUR + 1);
    w.settle();
    let s2 = w.session(&a);
    let list = w
        .app
        .req(Method::GET, "/v1/actions")
        .session(&s2)
        .send()
        .await
        .json();
    assert_eq!(list[0]["state"], "ready");
}

/// Review 2026-11-26 finding 2: two crossing revokes due in the same settle pass. The one due first
/// applies and supersedes the revoked device's own revoke, which must not apply afterwards.
#[tokio::test]
async fn crossing_revokes_due_together_apply_only_once() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (x, y) = (Hw::new(Platform::Linux), Hw::new(Platform::Android));
    w.seed(&x, t0 - 10 * HOUR, true);
    w.seed(&y, t0 - HOUR, true);
    let (sx, sy) = (w.session(&x), w.session(&y));
    let ak = json!({ "auth_key": w.acct.auth_key_b64() });
    w.op(
        &y,
        &sy,
        Method::POST,
        &format!("/v1/devices/{}/revoke", x.id.to_b64url()),
        OpCode::RevokeDevice,
        OpTarget::Device(x.id),
        &ak,
        false,
    )
    .await
    .assert_status(202);
    w.app.advance(1_000);
    w.op(
        &x,
        &sx,
        Method::POST,
        &format!("/v1/devices/{}/revoke", y.id.to_b64url()),
        OpCode::RevokeDevice,
        OpTarget::Device(y.id),
        &ak,
        false,
    )
    .await
    .assert_status(202);
    // Both due before the next settle (e.g. after downtime).
    w.app.advance(30 * HOUR);
    w.settle();
    assert!(w.revoked(&x) != w.revoked(&y), "exactly one revoke applies");
    assert!(w.revoked(&x), "the revoke due first wins");
    let states: Vec<String> = w.app.db(|c| {
        let mut st = c.prepare("SELECT state FROM delayed_actions ORDER BY started_at")?;
        let v = st
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    });
    assert_eq!(states, ["applied", "superseded"]);
}

/// Review 2026-11-26 findings 3/4: revocation (and any URL fetch) covers the verified path only;
/// extra client certificates that aren't on it are ignored.
#[test]
fn ek_path_excludes_unrelated_client_certificates() {
    use pvault_server::attest::tpm_roots;
    let tpm = tpm_emu::Tpm::new();
    let other = tpm_emu::Tpm::new();
    tpm_roots::trust_test_root(&tpm.root_der);
    let p = |d: &[u8]| pvault_server::pki::parse_cert(d).unwrap();
    let given = vec![p(&tpm.ek_cert), p(&other.root_der), p(&other.ek_cert)];
    let (path, root) =
        tpm_roots::verify_ek_chain(&given, &tpm_roots::roots(), std::time::SystemTime::now())
            .unwrap();
    assert_eq!(path.len(), 1);
    assert_eq!(path[0], given[0]);
    assert_eq!(root, p(&tpm.root_der));
}

/// D84 GAP-ATT-4 (review 2026-11-26 finding 5): a Windows device stays sign-in only on a keyless
/// account even with recorded TPM evidence.
#[tokio::test]
async fn windows_is_sign_in_only_even_when_attested() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (win, other) = (Hw::new(Platform::Windows), Hw::new(Platform::Linux));
    w.seed(&win, t0 - 10 * HOUR, true);
    w.seed(&other, t0 - HOUR, true);
    let s = w.session(&win);
    let ak = json!({ "auth_key": w.acct.auth_key_b64() });
    let r = w
        .op(
            &win,
            &s,
            Method::POST,
            &format!("/v1/devices/{}/revoke", other.id.to_b64url()),
            OpCode::RevokeDevice,
            OpTarget::Device(other.id),
            &ak,
            false,
        )
        .await;
    r.assert_error(403, "attestation_required");
    assert_eq!(
        r.json()["error"]["details"]["reason"],
        "windows_sign_in_only"
    );
}

/// Review 2026-11-26 finding 6: a device with an approval key can't use `AuthKey` instead of it.
#[tokio::test]
async fn auth_key_is_no_substitute_for_a_registered_approval_key() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (a, b) = (Hw::new(Platform::Linux), Hw::new(Platform::Android));
    w.seed(&a, t0 - 10 * HOUR, true);
    w.seed(&b, t0 - HOUR, true);
    let sb = w.session(&b);
    let ak = json!({ "auth_key": w.acct.auth_key_b64() });
    let r = w
        .op(
            &b,
            &sb,
            Method::POST,
            &format!("/v1/devices/{}/revoke", a.id.to_b64url()),
            OpCode::RevokeDevice,
            OpTarget::Device(a.id),
            &ak,
            false,
        )
        .await;
    r.assert_status(202);
    let aid = pvault_core::encoding::ActionId::from_b64url(
        r.json()["action"]["action_id"].as_str().unwrap(),
    )
    .unwrap();
    // The initiator cancels with AuthKey only: refused (it has an approval key).
    w.op(
        &b,
        &sb,
        Method::POST,
        &format!("/v1/actions/{aid}/cancel"),
        OpCode::ActionCancel,
        OpTarget::Action(aid),
        &ak,
        false,
    )
    .await
    .assert_error(401, "approval_required");
}

/// Review 2026-11-26 finding 7: keyless starts only from an `mp` session.
#[tokio::test]
async fn starts_need_an_mp_session() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (a, b) = (Hw::new(Platform::Linux), Hw::new(Platform::Android));
    w.seed(&a, t0 - 10 * HOUR, true);
    w.seed(&b, t0 - HOUR, true);
    let su = w.session_of(&a, SessionKind::Unlock);
    let ak = json!({ "auth_key": w.acct.auth_key_b64() });
    let r = w
        .op(
            &a,
            &su,
            Method::POST,
            &format!("/v1/devices/{}/revoke", b.id.to_b64url()),
            OpCode::RevokeDevice,
            OpTarget::Device(b.id),
            &ak,
            false,
        )
        .await;
    r.assert_error(403, "forbidden");
    assert_eq!(r.json()["error"]["details"]["reason"], "session_kind");
}

/// Keyless web sign-in (api.md §19.1 row 8). Review 2026-11-26 finding 9: a second call before the
/// approval is granted doesn't burn the reserved challenge; after approval it opens the session.
#[tokio::test]
async fn keyless_web_login_through_an_approval() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let a = Hw::new(Platform::Linux);
    w.seed(&a, t0 - 10 * HOUR, true);
    let sa = w.session(&a);
    let web = Hw::new(Platform::Web);
    w.seed(&web, t0 - HOUR, false);
    let ch = w.app.challenge(w.acct.account_id, web.id, Purpose::Login);
    let sig = {
        let m = DeviceLoginMessage::new(
            SignAlg::P256,
            Purpose::Login,
            ch,
            w.acct.account_id,
            web.id,
            Some(&w.acct.auth_key),
        )
        .unwrap()
        .encode();
        web.sign(&m)
    };
    let body = |approval: Option<&str>| {
        let mut b = json!({
            "account_id": w.acct.account_id.to_b64url(),
            "device_id": web.id.to_b64url(),
            "challenge": encode_b64url(&ch),
            "auth_key": w.acct.auth_key_b64(),
            "device_sig": encode_b64url(&sig),
        });
        if let Some(id) = approval {
            b["approval_id"] = json!(id);
        }
        b
    };
    let r = w
        .app
        .req(Method::POST, "/v1/auth/login")
        .json(&body(None))
        .send()
        .await;
    r.assert_status(202);
    let ap = r.json()["approval"].clone();
    let id = ap["approval_id"].as_str().unwrap().to_owned();
    let code = ap["code"].as_str().unwrap().to_owned();
    // Too early: refused, but the challenge survives.
    w.app
        .req(Method::POST, "/v1/auth/login")
        .json(&body(Some(&id)))
        .send()
        .await
        .assert_error(401, "approval_required");
    let approval_id = pvault_core::encoding::ApprovalId::from_b64url(&id).unwrap();
    w.op(
        &a,
        &sa,
        Method::POST,
        &format!("/v1/approvals/{approval_id}/approve"),
        OpCode::ApprovalApprove,
        OpTarget::Approval(approval_id),
        &json!({ "code": code }),
        true,
    )
    .await
    .assert_status(204);
    let r = w
        .app
        .req(Method::POST, "/v1/auth/login")
        .json(&body(Some(&id)))
        .send()
        .await;
    r.assert_status(200);
    assert_eq!(r.json()["session"]["kind"], "web");
    // Spent: a replay fails.
    let replay = w
        .app
        .req(Method::POST, "/v1/auth/login")
        .json(&body(Some(&id)))
        .send()
        .await;
    assert!(
        replay.status == 401 || replay.status == 409,
        "{}",
        replay.status
    );
}

// --- D89 (owner 2026-11-26): keyless edge cases -------------------------------------------------------

impl World {
    /// Starts a revoke of `target` from `by`; the action id.
    async fn start_revoke(&self, by: &Hw, target: &Hw) -> pvault_core::encoding::ActionId {
        let r = self
            .op(
                by,
                &self.session(by),
                Method::POST,
                &format!("/v1/devices/{}/revoke", target.id.to_b64url()),
                OpCode::RevokeDevice,
                OpTarget::Device(target.id),
                &json!({ "auth_key": self.acct.auth_key_b64() }),
                false,
            )
            .await;
        r.assert_status(202);
        pvault_core::encoding::ActionId::from_b64url(
            r.json()["action"]["action_id"].as_str().unwrap(),
        )
        .unwrap()
    }

    /// Starts an `mp_change` from `d` (`{auth_key}` alone); the answer.
    async fn start_mp_change(&self, d: &Hw) -> TestResponse {
        self.op(
            d,
            &self.session(d),
            Method::POST,
            "/v1/account/password",
            OpCode::AccountPassword,
            OpTarget::None,
            &json!({ "auth_key": self.acct.auth_key_b64() }),
            false,
        )
        .await
    }

    /// The `mp_change` finishing request of `action_id` from `d`: a well-formed body whose manifest is
    /// junk (the claim checks run before the manifest is verified, and a later failure rolls the
    /// claim back).
    async fn finish_mp_change(&self, d: &Hw, action_id: &str) -> TestResponse {
        let body = json!({
            "current_auth_key": self.acct.auth_key_b64(),
            "kdf_params": encode_b64url(&self.acct.kdf_params.to_bytes()),
            "auth_key": encode_b64url(&rand32()),
            "bundle_kek": encode_b64url(&[7u8; 105]),
            "account_manifest": encode_b64url(b"not a manifest"),
            "action_id": action_id,
        });
        self.op(
            d,
            &self.session(d),
            Method::POST,
            "/v1/account/password",
            OpCode::AccountPassword,
            OpTarget::None,
            &body,
            false,
        )
        .await
    }

    async fn cancel(&self, d: &Hw, id: pvault_core::encoding::ActionId) -> TestResponse {
        self.op(
            d,
            &self.session(d),
            Method::POST,
            &format!("/v1/actions/{id}/cancel"),
            OpCode::ActionCancel,
            OpTarget::Action(id),
            &json!({}),
            true,
        )
        .await
    }

    /// Every action of the account as the wire shows it, by id.
    async fn actions(&self, d: &Hw) -> std::collections::HashMap<String, Value> {
        let list = self
            .app
            .req(Method::GET, "/v1/actions")
            .session(&self.session(d))
            .send()
            .await
            .json();
        list.as_array()
            .unwrap()
            .iter()
            .map(|a| (a["action_id"].as_str().unwrap().to_owned(), a.clone()))
            .collect()
    }

    /// Starts a `key_add` from `d` through security-keys/begin + finish (a fresh synthetic key);
    /// the action id and the credential id.
    async fn start_key_add(&self, d: &Hw) -> (String, Vec<u8>) {
        signup_webauthn_support::trusted_ca();
        let ak = self.acct.auth_key_b64();
        let s = self.session(d);
        let r = self
            .op(
                d,
                &s,
                Method::POST,
                "/v1/security-keys/begin",
                OpCode::SecurityKeyBegin,
                OpTarget::None,
                &json!({ "auth_key": ak }),
                false,
            )
            .await;
        r.assert_status(200);
        let c = r.json()["ceremony"].clone();
        let key = signup_webauthn_support::Key::new();
        let cred = key.register(
            &c["options"],
            &signup_webauthn_support::Knobs::for_platform(d.platform),
        );
        signup_webauthn_support::post_credential(&self.app, &c, cred)
            .await
            .assert_status(200);
        let r = self
            .op(
                d,
                &s,
                Method::POST,
                "/v1/security-keys/finish",
                OpCode::SecurityKeyFinish,
                OpTarget::None,
                &json!({ "ceremony_id": c["ceremony_id"], "nickname": "Key X", "auth_key": ak }),
                false,
            )
            .await;
        r.assert_status(202);
        let a = &r.json()["action"];
        assert_eq!(a["kind"], "key_add");
        (
            a["action_id"].as_str().unwrap().to_owned(),
            pvault_core::encoding::decode_b64url(a["target"].as_str().unwrap()).unwrap(),
        )
    }

    /// `active` of a stored credential (None: not stored).
    fn credential_active(&self, cred: &[u8]) -> Option<bool> {
        let cred = cred.to_vec();
        self.app.db(move |c| {
            use rusqlite::OptionalExtension;
            Ok(c.query_row(
                "SELECT active FROM webauthn_credentials WHERE credential_id = ?1",
                [&cred],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(|v| v == 1))
        })
    }

    /// The push messages whose title contains `title`.
    fn pushes_containing(&self, title: &str) -> Vec<String> {
        self.push_messages()
            .into_iter()
            .filter(|(t, _)| t.contains(title))
            .map(|(_, m)| m)
            .collect()
    }

    fn push_messages(&self) -> Vec<(String, String)> {
        self.app.db(|c| {
            let mut st = c.prepare("SELECT title, message FROM push_outbox ORDER BY id")?;
            let v = st
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(v)
        })
    }
}

/// D89 item 1: a senior target cancels a junior device's revoke of itself; a junior target of a
/// senior revoke still can't (it is frozen).
#[tokio::test]
async fn d89_senior_target_cancels_a_revoke_of_itself() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (owner, intruder) = (Hw::new(Platform::Linux), Hw::new(Platform::Android));
    w.seed(&owner, t0 - 10 * HOUR, true);
    w.seed(&intruder, t0 - HOUR, true);
    // The one-device owner is no longer stuck with the intruder's revoke of it.
    let id = w.start_revoke(&intruder, &owner).await;
    w.cancel(&owner, id).await.assert_status(204);
    let a = &w.actions(&owner).await[&id.to_b64url()];
    assert_eq!(a["state"], "cancelled");
    assert_eq!(a["end_reason"], "cancelled");
    assert_eq!(a["ended_by_device"], owner.id.to_b64url());
    // The owner's revoke of the intruder: the intruder can't cancel it (frozen, not senior).
    let id = w.start_revoke(&owner, &intruder).await;
    w.cancel(&intruder, id)
        .await
        .assert_error(403, "device_under_revocation");
    w.app.advance(24 * HOUR);
    w.settle();
    assert!(w.revoked(&intruder));
    assert!(!w.revoked(&owner));
}

/// D89 item 2: a frozen device can't finish its own `ready` claim; once unfrozen it can again; a
/// claim that runs out while its initiator is frozen ends `expired` with `end_reason = frozen`.
#[tokio::test]
async fn d89_frozen_device_cannot_finish_its_claim_and_it_expires() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (senior, junior) = (Hw::new(Platform::Linux), Hw::new(Platform::Linux));
    w.seed(&senior, t0 - 10 * HOUR, true);
    w.seed(&junior, t0 - HOUR, true);
    let r = w.start_mp_change(&junior).await;
    r.assert_status(202);
    let mp = r.json()["action"]["action_id"].as_str().unwrap().to_owned();
    assert_eq!(r.json()["action"]["claim_until"], t0 + 96 * HOUR);
    // Ready since t0 + 24 h; the senior device starts revoking the junior one at t0 + 80 h.
    w.app.advance(80 * HOUR);
    w.settle();
    assert_eq!(w.actions(&senior).await[&mp]["state"], "ready");
    let rv = w.start_revoke(&senior, &junior).await;
    w.finish_mp_change(&junior, &mp)
        .await
        .assert_error(403, "device_under_revocation");
    assert_eq!(w.actions(&senior).await[&mp]["state"], "ready");
    // Unfrozen (the revoke cancelled): the claim checks pass again; the junk manifest then fails
    // later in the same transaction, so the row stays `ready`.
    w.cancel(&senior, rv).await.assert_status(204);
    let r = w.finish_mp_change(&junior, &mp).await;
    assert_ne!(r.code().as_deref(), Some("device_under_revocation"));
    assert_ne!(r.status.as_u16(), 200);
    assert_eq!(w.actions(&senior).await[&mp]["state"], "ready");
    // Frozen again until the claim window ends: expired, because frozen.
    w.app.advance(HOUR);
    let _rv2 = w.start_revoke(&senior, &junior).await;
    w.app.advance(16 * HOUR);
    w.settle();
    let a = &w.actions(&senior).await[&mp];
    assert_eq!(a["state"], "expired");
    assert_eq!(a["end_reason"], "frozen");
    // An unfrozen device's claim that runs out says plain `expired`.
    let r = w.start_mp_change(&senior).await;
    r.assert_status(202);
    let mp2 = r.json()["action"]["action_id"].as_str().unwrap().to_owned();
    w.app.advance(97 * HOUR);
    w.settle();
    let a = &w.actions(&senior).await[&mp2];
    assert_eq!(a["state"], "expired");
    assert_eq!(a["end_reason"], "expired");
}

/// D89 item 3 with the addendum (owner 2026-12-02): an applied `key_add` (started through
/// security-keys/begin + finish) cancels every other open action, pending and ready, whoever started
/// them, another key add too (whose inactive credential is deleted), with `end_reason = key_added`
/// and one push; a device `revoke` is never cancelled and still applies.
#[tokio::test]
async fn d89_key_add_applied_cancels_open_actions_but_never_a_revoke() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (a, b, c) = (
        Hw::new(Platform::Linux),
        Hw::new(Platform::Linux),
        Hw::new(Platform::Linux),
    );
    w.seed(&a, t0 - 10 * HOUR, true);
    w.seed(&b, t0 - 5 * HOUR, true);
    w.seed(&c, t0 - HOUR, true);
    // t0: a's mp_change (ready at t0 + 24 h) and a's key_add (due t0 + 24 h).
    let r = w.start_mp_change(&a).await;
    r.assert_status(202);
    let mp = r.json()["action"]["action_id"].as_str().unwrap().to_owned();
    let (ka, cred_a) = w.start_key_add(&a).await;
    // t0 + 1 h: b's own key_add (due t0 + 25 h); t0 + 2 h: b's revoke of c (due t0 + 26 h).
    w.app.advance(HOUR);
    let (kb, cred_b) = w.start_key_add(&b).await;
    assert_eq!(w.credential_active(&cred_b), Some(false));
    w.app.advance(HOUR);
    let rv = w.start_revoke(&b, &c).await.to_b64url();
    // t0 + 24 h: a's key_add applies.
    w.app.advance(22 * HOUR);
    w.settle();
    let aid = w.acct.account_id;
    assert_eq!(w.app.db(move |c| keyless::mode(c, &aid)), Mode::Keyed);
    let all = w.actions(&a).await;
    assert_eq!(all[&ka]["state"], "applied");
    assert_eq!(all[&ka]["end_reason"], "applied");
    assert_eq!(w.credential_active(&cred_a), Some(true));
    for id in [&mp, &kb] {
        assert_eq!(all[id]["state"], "cancelled", "{id}");
        assert_eq!(all[id]["end_reason"], "key_added");
        assert!(all[id]["ended_by_device"].is_null());
    }
    // The second key's inactive credential is gone (it never counted as a key).
    assert_eq!(w.credential_active(&cred_b), None);
    // The revoke survives and applies when due.
    assert_eq!(all[&rv]["state"], "pending");
    w.app.advance(2 * HOUR);
    w.settle();
    assert_eq!(w.actions(&a).await[&rv]["state"], "applied");
    assert!(w.revoked(&c));
    let cancelled = w.pushes_containing("account changes cancelled");
    assert_eq!(cancelled.len(), 1);
    assert!(
        cancelled[0]
            .contains("2 pending account changes cancelled because a security key was added")
    );
    assert!(!cancelled[0].contains("revoke"));
}

/// D89 addendum B: a key add whose initiator is frozen (a senior device's open revoke) waits past
/// `not_before`; the revoke's apply supersedes it, and a superseded key add cancels nothing.
#[tokio::test]
async fn d89_frozen_initiators_key_add_waits_and_is_superseded() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (senior, junior) = (Hw::new(Platform::Linux), Hw::new(Platform::Linux));
    w.seed(&senior, t0 - 10 * HOUR, true);
    w.seed(&junior, t0 - HOUR, true);
    let (ka, cred) = w.start_key_add(&junior).await;
    // t0 + 10 h: the senior device starts revoking the junior one (due t0 + 34 h).
    w.app.advance(10 * HOUR);
    let rv = w.start_revoke(&senior, &junior).await.to_b64url();
    // t0 + 20 h: the senior device's own mp_change (ready at t0 + 44 h).
    w.app.advance(10 * HOUR);
    let r = w.start_mp_change(&senior).await;
    r.assert_status(202);
    let mp = r.json()["action"]["action_id"].as_str().unwrap().to_owned();
    // t0 + 30 h: the key add is due but waits (not applied, not expired).
    w.app.advance(10 * HOUR);
    w.settle();
    let aid = w.acct.account_id;
    assert_eq!(w.app.db(move |c| keyless::mode(c, &aid)), Mode::Keyless);
    let all = w.actions(&senior).await;
    assert_eq!(all[&ka]["state"], "pending");
    assert_eq!(all[&mp]["state"], "pending");
    assert_eq!(w.credential_active(&cred), Some(false));
    // t0 + 34 h: the revoke applies and supersedes the junior device's key add.
    w.app.advance(4 * HOUR);
    w.settle();
    assert!(w.revoked(&junior));
    let all = w.actions(&senior).await;
    assert_eq!(all[&rv]["state"], "applied");
    assert_eq!(all[&ka]["state"], "superseded");
    assert_eq!(all[&ka]["end_reason"], "superseded");
    // Nothing was cancelled by it: the senior device's mp_change is still open, the account keyless.
    assert_eq!(all[&mp]["state"], "pending");
    assert_eq!(w.app.db(move |c| keyless::mode(c, &aid)), Mode::Keyless);
    assert_eq!(w.credential_active(&cred), None);
    assert!(w.pushes_containing("account changes cancelled").is_empty());
}

/// D89 addendum B: when the revoke that froze a key add's initiator is cancelled, the key add
/// applies at the next settle, and only then cancels the other open actions.
#[tokio::test]
async fn d89_frozen_initiators_key_add_applies_after_the_revoke_is_cancelled() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (senior, junior) = (Hw::new(Platform::Linux), Hw::new(Platform::Linux));
    w.seed(&senior, t0 - 10 * HOUR, true);
    w.seed(&junior, t0 - HOUR, true);
    let (ka, cred) = w.start_key_add(&junior).await;
    w.app.advance(10 * HOUR);
    let rv = w.start_revoke(&senior, &junior).await;
    let r = w.start_mp_change(&senior).await;
    r.assert_status(202);
    let mp = r.json()["action"]["action_id"].as_str().unwrap().to_owned();
    // Due at t0 + 24 h; waits while frozen.
    w.app.advance(15 * HOUR);
    w.settle();
    assert_eq!(w.actions(&senior).await[&ka]["state"], "pending");
    assert_eq!(w.actions(&senior).await[&mp]["state"], "pending");
    // The senior device cancels its revoke; the next settle applies the key add.
    w.cancel(&senior, rv).await.assert_status(204);
    w.settle();
    let aid = w.acct.account_id;
    assert_eq!(w.app.db(move |c| keyless::mode(c, &aid)), Mode::Keyed);
    let all = w.actions(&senior).await;
    assert_eq!(all[&ka]["state"], "applied");
    assert_eq!(all[&mp]["state"], "cancelled");
    assert_eq!(all[&mp]["end_reason"], "key_added");
    assert_eq!(w.credential_active(&cred), Some(true));
    assert_eq!(w.pushes_containing("account changes cancelled").len(), 1);
}

/// Orchestrator decision (D89 round 2): when a frozen device's claim runs out in the same settle
/// that applies the senior revoke, the revoke applies first and the claim ends `superseded`, not
/// `frozen`.
#[tokio::test]
async fn d89_revoke_applied_in_the_same_pass_supersedes_rather_than_freezes() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (senior, junior) = (Hw::new(Platform::Linux), Hw::new(Platform::Linux));
    w.seed(&senior, t0 - 10 * HOUR, true);
    w.seed(&junior, t0 - HOUR, true);
    let r = w.start_mp_change(&junior).await;
    r.assert_status(202);
    let mp = r.json()["action"]["action_id"].as_str().unwrap().to_owned();
    // claim_until t0 + 96 h; the revoke is due at t0 + 114 h; one settle at t0 + 120 h.
    w.app.advance(90 * HOUR);
    let rv = w.start_revoke(&senior, &junior).await.to_b64url();
    w.app.advance(30 * HOUR);
    w.settle();
    let all = w.actions(&senior).await;
    assert_eq!(all[&rv]["state"], "applied");
    assert_eq!(all[&mp]["state"], "superseded");
    assert_eq!(all[&mp]["end_reason"], "superseded");
}

/// Cancel seniority (crypto §26.3.2): a junior device that isn't the target, and a device enrolled
/// at the same moment as the initiator (target or not), get `403 not_senior`.
#[tokio::test]
async fn d89_cancel_needs_strict_seniority() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (a, b, c) = (
        Hw::new(Platform::Linux),
        Hw::new(Platform::Linux),
        Hw::new(Platform::Linux),
    );
    let (x, y) = (Hw::new(Platform::Linux), Hw::new(Platform::Android));
    w.seed(&a, t0 - 10 * HOUR, true);
    w.seed(&b, t0 - 5 * HOUR, true);
    w.seed(&c, t0 - HOUR, true);
    w.seed(&x, t0 - 3 * HOUR, true);
    w.seed(&y, t0 - 3 * HOUR, true);
    // A junior non-target.
    let id = w.start_revoke(&a, &b).await;
    w.cancel(&c, id).await.assert_error(403, "not_senior");
    // Equal enrolled_at, not the target.
    let id = w.start_revoke(&x, &c).await;
    w.cancel(&y, id).await.assert_error(403, "not_senior");
    // Equal enrolled_at, the target: not frozen (not senior), but not senior either.
    let id = w.start_revoke(&x, &y).await;
    w.cancel(&y, id).await.assert_error(403, "not_senior");
    // The initiator itself may.
    w.cancel(&x, id).await.assert_status(204);
}

/// D89 item 1 needs an approver: a senior target that is unattested, or not a native app, can't
/// cancel a junior device's revoke of it.
#[tokio::test]
async fn d89_senior_target_must_be_an_approver_to_cancel() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (unattested, extension, junior) = (
        Hw::new(Platform::Linux),
        Hw::new(Platform::Extension),
        Hw::new(Platform::Linux),
    );
    w.seed(&unattested, t0 - 10 * HOUR, false);
    w.seed(&extension, t0 - 9 * HOUR, true);
    w.seed(&junior, t0 - HOUR, true);
    let id = w.start_revoke(&junior, &unattested).await;
    w.cancel(&unattested, id)
        .await
        .assert_error(403, "attestation_required");
    let id = w.start_revoke(&junior, &extension).await;
    w.cancel(&extension, id)
        .await
        .assert_error(403, "native_app_required");
}

/// D89 item 4: with delay 0 a claim kind is `ready` at once and the 72 h window is unchanged; an
/// auto kind applies in the starting request.
#[tokio::test]
async fn d89_delay_zero_makes_claims_ready_at_once() {
    let _g = LOCK.lock().await;
    let app = TestApp::with_config(|c| {
        c.policy = ServerPolicyConfig::from_policy_toml(
            "[accounts]\nmin_security_keys = 0\n[keyless]\ndelay_min = \"0s\"\ndelay_default = \"0s\"",
        )
        .unwrap();
    })
    .await;
    let writer = DeviceId::random(&mut OsRng).unwrap();
    let acct = app.seed_account("alice", writer);
    let aid = acct.account_id;
    app.db(move |c| keyless::set_mode(c, &aid, Mode::Keyless, Some(0)));
    let w = World { app, acct };
    let t0 = w.app.now();
    let (a, b) = (Hw::new(Platform::Linux), Hw::new(Platform::Linux));
    w.seed(&a, t0 - 10 * HOUR, true);
    w.seed(&b, t0 - HOUR, true);
    let r = w.start_mp_change(&a).await;
    r.assert_status(202);
    let action = r.json()["action"].clone();
    assert_eq!(action["state"], "ready");
    assert_eq!(action["not_before"], t0);
    assert_eq!(action["claim_until"], t0 + 72 * HOUR);
    // Finishable at once (the claim checks pass; the junk manifest fails afterwards).
    let r = w
        .finish_mp_change(&a, action["action_id"].as_str().unwrap())
        .await;
    assert_ne!(r.code().as_deref(), Some("action_not_ready"));
    assert_ne!(r.code().as_deref(), Some("action_cancelled"));
    // An auto kind applies in the starting request.
    let r = w
        .op(
            &a,
            &w.session(&a),
            Method::POST,
            &format!("/v1/devices/{}/revoke", b.id.to_b64url()),
            OpCode::RevokeDevice,
            OpTarget::Device(b.id),
            &json!({ "auth_key": w.acct.auth_key_b64() }),
            false,
        )
        .await;
    r.assert_status(202);
    assert_eq!(r.json()["action"]["state"], "applied");
    assert!(w.revoked(&b));
}

// --- IP-9 review fixes (D94) ---------------------------------------------------------------------

use pvault_core::encoding::ApprovalId;
use pvault_server::auth::session::{SessionCtx, TokenTransport};
use pvault_server::db::actions::{self as action_store, ActionRow, Kind, State as ActionState};
use pvault_server::gate::NodeIdentity;

impl World {
    /// The `SessionCtx` a request of `d` on `s` would carry (for calling the keyless logic directly).
    fn ctx(&self, d: &Hw, s: &TestSession) -> SessionCtx {
        let now = self.app.now();
        SessionCtx {
            session_id: s.session_id,
            account_id: self.acct.account_id,
            device_id: d.id,
            kind: s.kind,
            platform: d.platform,
            role: d.platform.role(),
            sign_alg: SignAlg::P256,
            sign_pk: d.pk.clone(),
            account_state: AccountState::Active,
            node: NodeIdentity {
                node_stable_id: PHONE.stable_id.into(),
                node_name: PHONE.name.into(),
                peer_ip: PHONE.ip.parse().unwrap(),
            },
            created_at: now,
            token_expires_at: now + HOUR,
            absolute_expires_at: now + HOUR,
            transport: TokenTransport::Bearer,
            last_used_at: now,
        }
    }

    /// Runs `f` in a write transaction and returns its result (an error rolls back).
    fn try_db<T>(
        &self,
        f: impl FnOnce(&rusqlite::Connection) -> pvault_server::ApiResult<T>,
    ) -> pvault_server::ApiResult<T> {
        self.app
            .state
            .db
            .blocking(|c| pvault_server::db::run_tx(c, f, false))
    }

    fn set_mode(&self, mode: Mode) {
        let aid = self.acct.account_id;
        self.app
            .db(move |c| keyless::set_mode(c, &aid, mode, Some(24 * 3600)));
    }

    fn mode(&self) -> Mode {
        let aid = self.acct.account_id;
        self.app.db(move |c| keyless::mode(c, &aid))
    }

    /// Calls `actions::start` for a revoke of `target` by `by` (as the route would, after its checks).
    fn start_direct(
        &self,
        by: &Hw,
        s: &TestSession,
        kind: Kind,
        target: &Hw,
    ) -> pvault_server::ApiResult<ActionRow> {
        let (ctx, p, rng, now) = (
            self.ctx(by, s),
            self.app.state.config.policy.clone(),
            self.app.state.rng.clone(),
            self.app.now(),
        );
        let t = target.id.as_bytes().to_vec();
        self.try_db(move |c| {
            keyless::actions::start(
                c,
                &ctx,
                &p,
                rng.as_ref(),
                now,
                keyless::actions::Start {
                    kind,
                    target: Some(t),
                    params: json!({ "target_name": "x" }),
                    claim: false,
                    peer: (PHONE.stable_id, PHONE.name),
                },
            )
        })
    }

    /// Inserts an open action row as an older build (or a racing writer) could have left it.
    fn raw_action(&self, kind: Kind, by: &Hw, s: &TestSession, target: &[u8], not_before: i64) {
        let row = ActionRow {
            action_id: OsRng.array::<16>().unwrap(),
            account_id: self.acct.account_id,
            kind,
            target: Some(target.to_vec()),
            params: Some(json!({ "new_sign_pk": encode_b64url(&[4u8; 65]) })),
            state: ActionState::Pending,
            started_at: self.app.now(),
            not_before,
            claim_until: None,
            started_by_device: by.id,
            started_by_session: s.session_id,
            started_peer: PHONE.stable_id.into(),
            reminder_sent_at: None,
            ended_at: None,
            ended_by_device: None,
            end_reason: None,
        };
        self.app.db(move |c| action_store::insert(c, &row));
    }

    fn action_rows(&self) -> i64 {
        let aid = self.acct.account_id;
        self.app.db(move |c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM delayed_actions WHERE account_id = ?1",
                [&aid.as_bytes()[..]],
                |r| r.get(0),
            )?)
        })
    }

    /// `POST /v1/enrol/begin` for the new (Windows, sign-in only) device `n`, from `node`.
    async fn new_approval(&self, n: &Hw, node: &Node) -> (ApprovalId, String, [u8; 32]) {
        let r = self
            .app
            .req(Method::POST, "/v1/enrol/begin")
            .from(node)
            .json(&json!({
                "account_id": self.acct.account_id.to_b64url(),
                "auth_key": self.acct.auth_key_b64(),
                "device": { "device_id": n.id.to_b64url(), "name": "new pc", "platform": "windows", "sign_alg": 2, "sign_pk": encode_b64url(&n.pk) },
            }))
            .send()
            .await;
        r.assert_status(200);
        let j = r.json();
        let ap = &j["approval"];
        (
            ApprovalId::from_b64url(ap["approval_id"].as_str().unwrap()).unwrap(),
            ap["code"].as_str().unwrap().to_owned(),
            pvault_core::encoding::decode_b64url_array::<32>(j["challenge"].as_str().unwrap())
                .unwrap(),
        )
    }

    async fn approve(&self, by: &Hw, s: &TestSession, id: ApprovalId, code: &str) -> TestResponse {
        self.op(
            by,
            s,
            Method::POST,
            &format!("/v1/approvals/{id}/approve"),
            OpCode::ApprovalApprove,
            OpTarget::Approval(id),
            &json!({ "code": code }),
            true,
        )
        .await
    }

    async fn enrol_finish(&self, n: &Hw, id: ApprovalId, ch: [u8; 32]) -> TestResponse {
        let am = pvault_core::device::ApprovalKeyMessage::new(
            pvault_core::device::P256PublicKey::from_sec1_uncompressed(&n.apk).unwrap(),
            ch,
            self.acct.account_id,
            n.id,
            pvault_core::device::DevicePublicKey::from_bytes(SignAlg::P256, &n.pk).unwrap(),
        )
        .encode();
        self.app
            .req(Method::POST, "/v1/enrol/finish")
            .json(&json!({
                "approval_id": id.to_b64url(),
                "challenge": encode_b64url(&ch),
                "device_sig": encode_b64url(&dl_sig(n, Purpose::Enrol, ch, self.acct.account_id)),
                "approval_key": encode_b64url(&n.apk),
                "approval_key_sig": encode_b64url(&n.approve_sign(&am)),
                "approval_key_device_sig": encode_b64url(&n.sign(&am)),
            }))
            .send()
            .await
    }

    fn approval_state(&self, id: ApprovalId) -> String {
        self.app
            .db(move |c| pvault_server::db::approvals::get(c, id.as_bytes()))
            .unwrap()
            .state
    }
}

/// IP-9 review M1: `actions::start` decides the mode in its own transaction. On an account that is
/// keyed (set directly, or by a `key_add` that is due and applies in this very settle) it refuses
/// with `403 forbidden {reason: keyed_account}` and writes no row; `device_key` is refused as
/// unsupported (INFO).
#[tokio::test]
async fn ip9_start_decides_the_mode_in_its_write() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (a, b) = (Hw::new(Platform::Linux), Hw::new(Platform::Linux));
    w.seed(&a, t0 - 10 * HOUR, true);
    w.seed(&b, t0 - HOUR, true);
    let sa = w.session(&a);
    // INFO: nothing starts a `device_key` action.
    let e = w.start_direct(&a, &sa, Kind::DeviceKey, &b).unwrap_err();
    assert_eq!((e.status.as_u16(), e.code), (400, "bad_request"));
    assert_eq!(e.details.unwrap()["reason"], "unsupported_kind");
    // Keyed (as after a key add the route didn't see yet).
    w.set_mode(Mode::Keyed);
    let e = w.start_direct(&a, &sa, Kind::Revoke, &b).unwrap_err();
    assert_eq!((e.status.as_u16(), e.code), (403, "forbidden"));
    assert_eq!(e.details.as_ref().unwrap()["reason"], "keyed_account");
    assert_eq!(e.details.unwrap()["use"], "stepup");
    assert_eq!(w.action_rows(), 0);
    // A `key_add` that is due but not settled yet: the start's own settle applies it first.
    w.set_mode(Mode::Keyless);
    let (ka, cred) = w.start_key_add(&a).await;
    assert_eq!(w.credential_active(&cred), Some(false));
    w.app.advance(24 * HOUR);
    let sa = w.session(&a);
    let e = w.start_direct(&a, &sa, Kind::Revoke, &b).unwrap_err();
    assert_eq!(e.details.unwrap()["reason"], "keyed_account");
    // The settle ran in a transaction that rolled back; the next one applies the key add for real.
    w.settle();
    assert_eq!(w.mode(), Mode::Keyed);
    assert_eq!(w.actions(&a).await[&ka]["state"], "applied");
    assert_eq!(w.credential_active(&cred), Some(true));
    assert_eq!(w.action_rows(), 1);
    // While keyless, the same start goes through.
    w.set_mode(Mode::Keyless);
    let sa = w.session(&a);
    w.start_direct(&a, &sa, Kind::Revoke, &b).unwrap();
}

/// IP-9 review M1: an auto action found open on a keyed account ends `superseded` at apply (a revoke
/// still applies, D89), and a claim kind can't be finished there (`409 action_cancelled`).
#[tokio::test]
async fn ip9_apply_and_claim_refuse_on_a_keyed_account() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (a, c) = (Hw::new(Platform::Linux), Hw::new(Platform::Linux));
    w.seed(&a, t0 - 10 * HOUR, true);
    w.seed(&c, t0 - HOUR, true);
    let sa = w.session(&a);
    let r = w.start_mp_change(&a).await;
    r.assert_status(202);
    let mp = r.json()["action"]["action_id"].as_str().unwrap().to_owned();
    let r = w
        .op(
            &a,
            &sa,
            Method::POST,
            "/v1/account/policy",
            OpCode::AccountPolicy,
            OpTarget::None,
            &json!({ "auth_key": w.acct.auth_key_b64(), "action_delay_s": 2 * 3600 }),
            false,
        )
        .await;
    r.assert_status(202);
    let dl = r.json()["action"]["action_id"].as_str().unwrap().to_owned();
    let rv = w.start_revoke(&a, &c).await.to_b64url();
    // The account turns keyed without the cancel-all (a row that slipped in after it).
    w.set_mode(Mode::Keyed);
    w.app.advance(25 * HOUR);
    w.settle();
    let all = w.actions(&a).await;
    assert_eq!(all[&dl]["state"], "superseded");
    assert_eq!(all[&dl]["end_reason"], "superseded");
    assert_eq!(all[&rv]["state"], "applied");
    assert!(w.revoked(&c));
    // The delay was not lowered.
    let aid = w.acct.account_id;
    let p = w.app.state.config.policy.clone();
    assert_eq!(w.app.db(move |c| keyless::delay_s(c, &aid, &p)), 24 * 3600);
    // The claim kind can't be finished on a keyed account.
    let (ctx, p, now) = (
        w.ctx(&a, &w.session(&a)),
        w.app.state.config.policy.clone(),
        w.app.now(),
    );
    let id: [u8; 16] = pvault_core::encoding::decode_b64url_array(&mp).unwrap();
    let e = w
        .try_db(move |c| keyless::actions::claim(c, &ctx, &p, Kind::MpChange, &id, now))
        .unwrap_err();
    assert_eq!((e.status.as_u16(), e.code), (409, "action_cancelled"));
}

/// INFO: a `device_key` row (only an older build could have written one) never swaps the key: it
/// ends `superseded` when due.
#[tokio::test]
async fn ip9_device_key_action_is_refused_at_apply() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (a, b) = (Hw::new(Platform::Linux), Hw::new(Platform::Linux));
    w.seed(&a, t0 - 10 * HOUR, true);
    w.seed(&b, t0 - HOUR, true);
    let sa = w.session(&a);
    w.raw_action(Kind::DeviceKey, &a, &sa, b.id.as_bytes(), t0 + HOUR);
    w.app.advance(2 * HOUR);
    w.settle();
    let all = w.actions(&a).await;
    let row = all.values().next().unwrap();
    assert_eq!(row["kind"], "device_key");
    assert_eq!(row["state"], "superseded");
    let id = b.id;
    assert_eq!(
        w.app.db(move |c| devices::get(c, &id)).unwrap().sign_pk,
        b.pk
    );
}

/// IP-9 review L7: the internal open-action list has no cap; a recovery supersedes all of them.
#[tokio::test]
async fn ip9_open_actions_are_not_capped_internally() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let a = Hw::new(Platform::Linux);
    w.seed(&a, t0 - HOUR, true);
    let sa = w.session(&a);
    // One open action per (kind, target): 250 targets.
    for _ in 0..250 {
        let t = OsRng.array::<16>().unwrap();
        w.raw_action(Kind::ApprovalKey, &a, &sa, &t, t0 + 24 * HOUR);
    }
    let aid = w.acct.account_id;
    assert_eq!(
        w.app
            .db(move |c| action_store::open_of_account(c, &aid))
            .len(),
        250
    );
    let now = w.app.now();
    w.app
        .db(move |c| keyless::actions::supersede_all(c, &aid, now));
    assert!(
        w.app
            .db(move |c| action_store::open_of_account(c, &aid))
            .is_empty()
    );
}

/// IP-9 review M3: approvals are void once the account is keyed. On a keyed account approve and
/// use answer `410 approval_expired {reason: key_added}`; an applied `key_add` voids the open ones.
#[tokio::test]
async fn ip9_approvals_are_void_once_keyed() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let a = Hw::new(Platform::Linux);
    w.seed(&a, t0 - HOUR, true);
    let sa = w.session(&a);
    let (n1, n2) = (Hw::new(Platform::Windows), Hw::new(Platform::Windows));
    let (id1, code1, ch1) = w.new_approval(&n1, &PHONE).await;
    w.approve(&a, &sa, id1, &code1).await.assert_status(204);
    let (id2, code2, _) = w.new_approval(&n2, &PHONE).await;
    // Keyed: neither approve nor use.
    w.set_mode(Mode::Keyed);
    let r = w.approve(&a, &sa, id2, &code2).await;
    r.assert_error(410, "approval_expired");
    assert_eq!(r.json()["error"]["details"]["reason"], "key_added");
    assert_eq!(w.approval_state(id2), "expired");
    let r = w.enrol_finish(&n1, id1, ch1).await;
    r.assert_error(410, "approval_expired");
    assert_eq!(r.json()["error"]["details"]["reason"], "key_added");
    // An applied key add voids the open approvals (approved and waiting).
    w.set_mode(Mode::Keyless);
    let (id3, _, _) = w.new_approval(&Hw::new(Platform::Windows), &LAPTOP).await;
    assert_eq!(w.approval_state(id1), "approved");
    w.start_key_add(&a).await;
    w.app.advance(24 * HOUR);
    w.settle();
    assert_eq!(w.mode(), Mode::Keyed);
    assert_eq!(w.approval_state(id1), "expired");
    assert_eq!(w.approval_state(id3), "expired");
    w.enrol_finish(&n1, id1, ch1)
        .await
        .assert_error(410, "approval_expired");
}

/// IP-9 review L1: the approver checks run again inside the write (after the lazy settle): a
/// revoked or frozen device, or an approval key other than the one the signature was checked with,
/// is refused.
#[tokio::test]
async fn ip9_approver_is_rechecked_in_the_write() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (a, b) = (Hw::new(Platform::Linux), Hw::new(Platform::Linux));
    w.seed(&a, t0 - 10 * HOUR, true);
    w.seed(&b, t0 - HOUR, true);
    let sb = w.session(&b);
    let check = |apk: Option<Vec<u8>>| {
        let (ctx, p, now) = (
            w.ctx(&b, &sb),
            w.app.state.config.policy.clone(),
            w.app.now(),
        );
        w.try_db(move |c| keyless::recheck_approver(c, &ctx, &p, apk.as_deref(), now))
            .map(|_| ())
            .map_err(|e| e.code)
    };
    assert_eq!(check(Some(b.apk.clone())), Ok(()));
    // The approval key changed since the signature was checked.
    assert_eq!(check(Some(a.apk.clone())), Err("approval_required"));
    assert_eq!(check(None), Err("approval_required"));
    // A senior device started revoking it meanwhile: frozen.
    w.start_revoke(&a, &b).await;
    assert_eq!(check(Some(b.apk.clone())), Err("device_under_revocation"));
    // The revoke applied (by the settle in this very check).
    w.app.advance(25 * HOUR);
    assert_eq!(check(Some(b.apk.clone())), Err("device_revoked"));
}

/// IP-9 review L2: lowering `mp_max_age_s` on a keyless account (immediate) caps the open sessions.
#[tokio::test]
async fn ip9_keyless_mp_max_age_lowering_caps_sessions() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (a, b) = (Hw::new(Platform::Linux), Hw::new(Platform::Linux));
    w.seed(&a, t0 - HOUR, true);
    w.seed(&b, t0 - 2 * HOUR, true);
    let (sa, sb) = (w.session(&a), w.session(&b));
    let r = w
        .op(
            &a,
            &sa,
            Method::POST,
            "/v1/account/policy",
            OpCode::AccountPolicy,
            OpTarget::None,
            &json!({ "auth_key": w.acct.auth_key_b64(), "mp_max_age_s": 3 * 3600 }),
            false,
        )
        .await;
    r.assert_status(200);
    assert_eq!(r.json()["mp_max_age_s"], 3 * 3600);
    let abs = |s: &TestSession| {
        let sid = s.session_id;
        w.app.db(move |c| {
            Ok(c.query_row(
                "SELECT absolute_expires_at FROM sessions WHERE session_id = ?1",
                [&sid.as_bytes()[..]],
                |r| r.get::<_, i64>(0),
            )?)
        })
    };
    // `last_mp_login_at + mp_max_age_s`.
    assert_eq!(abs(&sa), t0 + 2 * HOUR);
    assert_eq!(abs(&sb), t0 + HOUR);
}

/// IP-9 review L5: an account-wide alert band on approvals created: the 10th in 24 hours alerts
/// (whatever the peers), the 11th doesn't; nothing is blocked.
#[tokio::test]
async fn ip9_approval_flood_alerts_at_ten() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let a = Hw::new(Platform::Linux);
    w.seed(&a, t0 - HOUR, true);
    for i in 0..9 {
        let node = if i % 2 == 0 { &PHONE } else { &LAPTOP };
        w.new_approval(&Hw::new(Platform::Windows), node).await;
    }
    assert!(w.pushes_containing("many device approvals").is_empty());
    w.app.advance(16 * 60_000);
    w.new_approval(&Hw::new(Platform::Windows), &PHONE).await;
    let flood = w.pushes_containing("many device approvals");
    assert_eq!(flood.len(), 1);
    assert!(flood[0].contains("Count: 10 in 24 hours."), "{}", flood[0]);
    w.new_approval(&Hw::new(Platform::Windows), &LAPTOP).await;
    assert_eq!(w.pushes_containing("many device approvals").len(), 1);
}

/// D97 follow-up (api.md §19.2 "Rate limits"): an account-wide alert band on delayed-action starts:
/// the 10th start in 24 hours (from any device) pushes one high-priority `action_flood`, the 11th
/// doesn't; nothing is blocked.
#[tokio::test]
async fn action_starts_alert_at_ten_and_never_block() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let (a, b) = (Hw::new(Platform::Linux), Hw::new(Platform::Linux));
    w.seed(&a, t0 - 2 * HOUR, true);
    w.seed(&b, t0 - HOUR, true);
    let (sa, sb) = (w.session(&a), w.session(&b));
    let start = |by: &Hw, s: &TestSession| {
        w.start_direct(by, s, Kind::Revoke, &Hw::new(Platform::Linux))
            .expect("a start below the per-device limit is never blocked by the band")
    };
    for i in 0..9 {
        if i % 2 == 0 {
            start(&a, &sa)
        } else {
            start(&b, &sb)
        };
    }
    assert!(w.pushes_containing("many account changes").is_empty());
    start(&b, &sb);
    let flood = w.pushes_containing("many account changes");
    assert_eq!(flood.len(), 1);
    assert!(flood[0].contains("Count: 10 in 24 hours."), "{}", flood[0]);
    start(&a, &sa);
    assert_eq!(w.pushes_containing("many account changes").len(), 1);
    let ev = pvault_server::routes::misc::push::Alert::ActionFlood;
    assert_eq!(ev.event_name(), "action_flood");
    assert!(pvault_server::policy::ALWAYS_ON_EVENTS.contains(&"action_flood"));
}

/// IP-9 review L3: row 66 needs a hardware-declared (P-256) device key on keyed accounts too.
#[tokio::test]
async fn ip9_row_66_refuses_a_software_device_key_on_a_keyed_account() {
    let _g = LOCK.lock().await;
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("bob");
    assert_eq!(
        app.db(move |c| keyless::mode(c, &acct.account_id)),
        Mode::Keyed
    );
    let ask = p256::ecdsa::SigningKey::from_slice(&rand32()).unwrap();
    let body = serde_json::to_vec(&json!({
        "approval_pk": encode_b64url(&point(&ask)),
        "approval_key_sig": encode_b64url(&[1u8; 64]),
        "approval_key_device_sig": encode_b64url(&[1u8; 64]),
        "auth_key": acct.auth_key_b64(),
    }))
    .unwrap();
    app.req(
        Method::POST,
        &format!("/v1/devices/{}/approval-key", dev.device_id),
    )
    .session(&s)
    .idem(&idem_key())
    .header("content-type", "application/json")
    .body(body)
    .device_op(
        &dev,
        acct.account_id,
        OpCode::ApprovalKey,
        OpTarget::Device(dev.device_id),
    )
    .send()
    .await
    .assert_error(403, "hardware_key_required");
}

/// A keyless `key_add` at delay 0 applies in the starting request: the credential is stored before
/// the settle, so it is found and activated (and not dropped as an unused pending key), and the
/// account is keyed (IP-9 verification of the `key_finish` reorder).
#[tokio::test]
async fn ip9_key_add_at_delay_zero_applies_at_once() {
    let _g = LOCK.lock().await;
    let app = TestApp::with_config(|c| {
        c.policy = ServerPolicyConfig::from_policy_toml(
            "[accounts]\nmin_security_keys = 0\n[keyless]\ndelay_min = \"0s\"\ndelay_default = \"0s\"\n[webauthn]\nwithout_mds = \"yubikey\"",
        )
        .unwrap();
    })
    .await;
    let writer = DeviceId::random(&mut OsRng).unwrap();
    let acct = app.seed_account("alice", writer);
    let aid = acct.account_id;
    app.db(move |c| keyless::set_mode(c, &aid, Mode::Keyless, Some(0)));
    let w = World { app, acct };
    let t0 = w.app.now();
    let a = Hw::new(Platform::Linux);
    w.seed(&a, t0 - HOUR, true);
    let (ka, cred) = w.start_key_add(&a).await;
    assert_eq!(w.credential_active(&cred), Some(true));
    assert_eq!(w.mode(), Mode::Keyed);
    let row = &w.actions(&a).await[&ka];
    assert_eq!(row["state"], "applied");
    assert_eq!(row["end_reason"], "applied");
    // A later settle keeps it (it is active, not a pending key).
    w.settle();
    assert_eq!(w.credential_active(&cred), Some(true));
}

/// IP-9 weakness 4 (D97): an enrolment asked from a node no device of the account has used (a live
/// phishing relay) is flagged to the approver, in the list and in the sync view; the approver's own
/// peer is shown next to it.
#[tokio::test]
async fn an_approval_from_an_unknown_peer_is_flagged() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let a = Hw::new(Platform::Linux);
    w.seed(&a, t0 - HOUR, true);
    let sa = w.session(&a);
    let n = Hw::new(Platform::Windows);
    let body = json!({
        "account_id": w.acct.account_id.to_b64url(),
        "auth_key": w.acct.auth_key_b64(),
        "device": { "device_id": n.id.to_b64url(), "name": "relay pc", "platform": "windows", "sign_alg": 2, "sign_pk": encode_b64url(&n.pk) },
    });
    let r = w
        .app
        .req(Method::POST, "/v1/enrol/begin")
        .from(&LAPTOP)
        .json(&body)
        .send()
        .await;
    r.assert_status(200);
    let list = w
        .app
        .req(Method::GET, "/v1/approvals")
        .session(&sa)
        .send()
        .await
        .json();
    let ap = &list[0];
    assert!(ap["peer"].as_str().unwrap().starts_with("laptop"));
    assert!(ap["viewer_peer"].as_str().unwrap().starts_with("iphone"));
    assert_eq!(ap["same_peer"], false);
    assert_eq!(ap["peer_known"], false);
    let sync = w
        .app
        .req(Method::GET, "/v1/sync?account_after=0&events_after=0")
        .session(&sa)
        .send()
        .await
        .json();
    let synced = &sync["account"]["approvals"][0];
    assert_eq!(synced["approval_id"], ap["approval_id"]);
    assert_eq!(synced["same_peer"], false);
    assert_eq!(synced["peer_known"], false);
    // Once another device of the account has been seen on that node, the peer is known (still not
    // the approver's own).
    let b = Hw::new(Platform::Linux);
    w.seed(&b, t0 - HOUR, true);
    let bid = b.id;
    w.app.db(move |c| {
        c.execute(
            "UPDATE devices SET last_seen_node = ?1 WHERE device_id = ?2",
            rusqlite::params![LAPTOP.stable_id, &bid.as_bytes()[..]],
        )?;
        Ok(())
    });
    let list = w
        .app
        .req(Method::GET, "/v1/approvals")
        .session(&sa)
        .send()
        .await
        .json();
    assert_eq!(list[0]["same_peer"], false);
    assert_eq!(list[0]["peer_known"], true);
}

/// D100 F6: with a delay under an hour the reminder goes out at the start; its text names the real
/// time the change takes effect, never "in 1 hour".
#[tokio::test]
async fn a_reminder_names_the_real_time() {
    let _g = LOCK.lock().await;
    let app = TestApp::with_config(|c| {
        c.policy = ServerPolicyConfig::from_policy_toml(
            "[accounts]\nmin_security_keys = 0\n[keyless]\ndelay_min = \"0s\"\ndelay_default = \"0s\"\n[webauthn]\nwithout_mds = \"yubikey\"",
        )
        .unwrap();
    })
    .await;
    let writer = DeviceId::random(&mut OsRng).unwrap();
    let acct = app.seed_account("alice", writer);
    let aid = acct.account_id;
    app.db(move |c| keyless::set_mode(c, &aid, Mode::Keyless, Some(120)));
    let w = World { app, acct };
    let t0 = w.app.now();
    let a = Hw::new(Platform::Linux);
    let b = Hw::new(Platform::Linux);
    w.seed(&a, t0 - 2 * HOUR, true);
    w.seed(&b, t0 - HOUR, true);
    let sa = w.session(&a);
    let r = w
        .op(
            &a,
            &sa,
            Method::POST,
            &format!("/v1/devices/{}/revoke", b.id.to_b64url()),
            OpCode::RevokeDevice,
            OpTarget::Device(b.id),
            &json!({ "auth_key": w.acct.auth_key_b64() }),
            false,
        )
        .await;
    r.assert_status(202);
    let not_before = r.json()["action"]["not_before"].as_i64().unwrap();
    w.settle();
    let pushes: Vec<(String, String)> = w.app.db(|c| {
        let mut st = c.prepare("SELECT title, message FROM push_outbox ORDER BY id")?;
        let v = st
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    });
    let (title, msg) = pushes
        .iter()
        .find(|(t, _)| t.contains("account change soon"))
        .expect("reminder queued at the start");
    assert!(
        !title.contains("1 hour") && !msg.contains("1 hour"),
        "{msg}"
    );
    let at = pvault_server::routes::misc::push::format_utc(not_before);
    assert!(
        msg.contains(&format!("It takes effect at {at} unless cancelled.")),
        "{msg}"
    );
}

/// Audit run 2, D105 (a): begins a key add from `b` on the keyless account two minutes before `a`'s
/// own `key_add` is due and registers a key in it; the ceremony and `b`'s session.
async fn audit2_begin_before_owner_key_add_applies(
    w: &World,
    a: &Hw,
    b: &Hw,
) -> (Value, TestSession) {
    let t0 = w.app.now();
    w.seed(a, t0 - 10 * HOUR, true);
    w.seed(b, t0 - HOUR, true);
    let (_, cred1) = w.start_key_add(a).await;
    assert_eq!(w.credential_active(&cred1), Some(false));
    w.app.advance(24 * HOUR - 2 * 60_000);
    assert_eq!(w.mode(), Mode::Keyless);
    signup_webauthn_support::trusted_ca();
    let s = w.session(b);
    let r = w
        .op(
            b,
            &s,
            Method::POST,
            "/v1/security-keys/begin",
            OpCode::SecurityKeyBegin,
            OpTarget::None,
            &json!({ "auth_key": w.acct.auth_key_b64() }),
            false,
        )
        .await;
    r.assert_status(200);
    let c = r.json()["ceremony"].clone();
    let key = signup_webauthn_support::Key::new();
    let cred = key.register(
        &c["options"],
        &signup_webauthn_support::Knobs::for_platform(b.platform),
    );
    signup_webauthn_support::post_credential(&w.app, &c, cred)
        .await
        .assert_status(200);
    (c, s)
}

/// Audit run 2 (medium), D105 (a): a key add begun while the account is keyless (no step-up) is
/// refused at finish once another `key_add` made the account keyed: `403 keyed_account`, no
/// credential stored. Before the fix the finish took the keyed path and stored the key active at
/// once, with no step-up, no delay and no alert-and-cancel window.
#[tokio::test]
async fn audit2_keyless_begun_key_add_is_refused_once_the_account_is_keyed() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let (a, b) = (Hw::new(Platform::Linux), Hw::new(Platform::Linux));
    let (c, s) = audit2_begin_before_owner_key_add_applies(&w, &a, &b).await;
    // +3 min: the owner's key_add is due; the ceremony is 3 min old (TTL 5 min).
    w.app.advance(3 * 60_000);
    let r = w
        .op(
            &b,
            &s,
            Method::POST,
            "/v1/security-keys/finish",
            OpCode::SecurityKeyFinish,
            OpTarget::None,
            &json!({
                "ceremony_id": c["ceremony_id"],
                "nickname": "Second key",
                "auth_key": w.acct.auth_key_b64(),
            }),
            false,
        )
        .await;
    r.assert_error(403, "forbidden");
    assert_eq!(r.json()["error"]["details"]["reason"], "keyed_account");
    assert_eq!(w.mode(), Mode::Keyed);
    let aid = w.acct.account_id;
    let (active, all): (i64, i64) = w.app.db(move |c| {
        Ok(c.query_row(
            "SELECT COALESCE(SUM(active), 0), COUNT(*) FROM webauthn_credentials WHERE account_id = ?1",
            [&aid.as_bytes()[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?)
    });
    assert_eq!((active, all), (1, 1), "only the owner's key exists");
    assert_eq!(w.actions(&a).await.len(), 1, "no second action was started");
}

/// D105 (a), second half: the applied `key_add` ends the account's open key-add ceremonies
/// (`cancel_on_key_add`), like the approvals it voids.
#[tokio::test]
async fn audit2_applied_key_add_ends_open_key_add_ceremonies() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let (a, b) = (Hw::new(Platform::Linux), Hw::new(Platform::Linux));
    let (c, _s) = audit2_begin_before_owner_key_add_applies(&w, &a, &b).await;
    let id = pvault_core::encoding::decode_b64url(c["ceremony_id"].as_str().unwrap()).unwrap();
    let expires = |w: &World| {
        let id = id.clone();
        w.app.db(move |c| {
            Ok(c.query_row(
                "SELECT expires_at FROM ceremonies WHERE ceremony_id = ?1",
                [&id],
                |r| r.get::<_, i64>(0),
            )?)
        })
    };
    assert!(expires(&w) > w.app.now() + 3 * 60_000);
    w.app.advance(3 * 60_000);
    w.settle();
    assert_eq!(w.mode(), Mode::Keyed);
    assert!(
        expires(&w) <= w.app.now(),
        "the open key_add ceremony ended when the key_add applied"
    );
    // A still-keyless control: the same begin and finish one minute later start the delayed action.
    let w = world().await;
    let (a, b) = (Hw::new(Platform::Linux), Hw::new(Platform::Linux));
    let (c, s) = audit2_begin_before_owner_key_add_applies(&w, &a, &b).await;
    w.app.advance(60_000);
    let r = w
        .op(
            &b,
            &s,
            Method::POST,
            "/v1/security-keys/finish",
            OpCode::SecurityKeyFinish,
            OpTarget::None,
            &json!({
                "ceremony_id": c["ceremony_id"],
                "nickname": "Second key",
                "auth_key": w.acct.auth_key_b64(),
            }),
            false,
        )
        .await;
    r.assert_status(202);
    assert_eq!(w.mode(), Mode::Keyless);
    assert_eq!(w.actions(&a).await.len(), 2);
}

/// Audit run 2, D105 (e): the immediate (tightening) keyless policy change needs an approver device.
/// A sign-in-only device (unattested, crypto §26.11) and a frozen one (target of a senior device's
/// open revoke, §26.3.2) are refused for both immediate changes and nothing changes; before the fix
/// they got `200` and could stretch the owner's revoke of that very device from 24 h to 14 days.
#[tokio::test]
async fn audit2_immediate_keyless_policy_change_needs_an_approver() {
    let _g = LOCK.lock().await;
    let w = world().await;
    let t0 = w.app.now();
    let owner = Hw::new(Platform::Linux);
    let win = Hw::new(Platform::Windows);
    let junior = Hw::new(Platform::Linux);
    w.seed(&owner, t0 - 10 * HOUR, true);
    w.seed(&win, t0 - HOUR, false);
    w.seed(&junior, t0 - HOUR, true);
    let ak = w.acct.auth_key_b64();
    let aid = w.acct.account_id;
    let policy_now = |w: &World| -> (Option<i64>, i64) {
        w.app.db(move |c| {
            Ok(c.query_row(
                "SELECT action_delay_s, mp_max_age_s FROM accounts WHERE account_id = ?1",
                [&aid.as_bytes()[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
    };
    let before = policy_now(&w);
    // The owner's revoke freezes the junior device.
    w.start_revoke(&owner, &junior).await;
    let (sw, sj) = (w.session(&win), w.session(&junior));
    for (d, s, code) in [
        (&win, &sw, "attestation_required"),
        (&junior, &sj, "device_under_revocation"),
    ] {
        for body in [
            json!({ "auth_key": ak, "action_delay_s": 14 * 86_400 }),
            json!({ "auth_key": ak, "mp_max_age_s": 3600 }),
        ] {
            w.op(
                d,
                s,
                Method::POST,
                "/v1/account/policy",
                OpCode::AccountPolicy,
                OpTarget::None,
                &body,
                false,
            )
            .await
            .assert_error(403, code);
        }
    }
    assert_eq!(policy_now(&w), before, "nothing changed");
    // Control: an approver device still tightens at once.
    let so = w.session(&owner);
    w.op(
        &owner,
        &so,
        Method::POST,
        "/v1/account/policy",
        OpCode::AccountPolicy,
        OpTarget::None,
        &json!({ "auth_key": ak, "action_delay_s": 14 * 86_400 }),
        false,
    )
    .await
    .assert_status(200);
    assert_eq!(policy_now(&w).0, Some(14 * 86_400));
}
