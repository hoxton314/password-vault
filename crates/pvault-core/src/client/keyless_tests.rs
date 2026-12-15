//! Keyless request shapes against a recording fake server (api.md §19): the approval-key signature
//! beside the device-op signature, `auth_key` for the `MP` factor, claim injection, `202 {action}`.

use std::sync::{Arc, Mutex};

use p256::ecdsa::signature::Signer as _;
use serde_json::{Value, json};

use super::keyless::{ApprovalSigner, Confirm, Outcome};
use super::state::{SessionToken, UnlockKeys};
use super::*;
use crate::device::{
    ApprovalCode, DeviceApprovalMessage, DeviceOpMessage, DevicePublicKey, OpCode, OpTarget,
    P256PublicKey, SessionId, SignAlg,
};
use crate::encoding::{
    AccountId, ActionId, ApprovalId, DeviceId, decode_b64url, decode_b64url_array, encode_b64url,
};
use crate::kdf::{AuthKey, KdfParams, Kek};
use crate::secret::{SecretArray, SecretString};

const ACCT: AccountId = AccountId::from_bytes([1; 16]);
const DEV: DeviceId = DeviceId::from_bytes([2; 16]);
const CHALLENGE: [u8; 32] = [0xc7; 32];

#[derive(Clone)]
struct Seen {
    path: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
}

#[derive(Clone, Default)]
struct Fake {
    seen: Arc<Mutex<Vec<Seen>>>,
    /// The answer to the next non-challenge request.
    answer: Arc<Mutex<Option<(u16, Value)>>>,
}

impl Transport for Fake {
    async fn send(&self, req: Request) -> core::result::Result<Response, TransportError> {
        let body = if req.path == "/v1/auth/challenge" {
            (200, json!({ "challenge": encode_b64url(&CHALLENGE) }))
        } else {
            self.answer
                .lock()
                .unwrap()
                .take()
                .unwrap_or((204, Value::Null))
        };
        self.seen.lock().unwrap().push(Seen {
            path: req.path.clone(),
            headers: req.headers.clone(),
            body: req.body.clone(),
        });
        Ok(Response {
            status: body.0,
            headers: vec![],
            body: if body.1.is_null() {
                Vec::new()
            } else {
                serde_json::to_vec(&body.1).unwrap()
            },
        })
    }
}

struct TestApprovalKey(p256::ecdsa::SigningKey);

impl ApprovalSigner for TestApprovalKey {
    fn public_key(&self) -> [u8; 65] {
        let p = self.0.verifying_key().to_sec1_point(false);
        p.as_bytes().try_into().unwrap()
    }
    fn sign_async<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a> {
        let sig: p256::ecdsa::Signature = self.0.sign(message);
        let sig = sig.normalize_s();
        Box::pin(core::future::ready(Ok(sig.to_bytes().into())))
    }
}

fn approval_key() -> TestApprovalKey {
    TestApprovalKey(p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap())
}

fn client(fake: &Fake, with_auth_key: bool) -> Client<Fake, SoftwareSigner> {
    let signer = SoftwareSigner::from_seed(crate::sig::Ed25519Seed::from_secret(
        SecretArray::from_array([9; 32]),
    ))
    .unwrap();
    let state = DeviceState::new(
        "owner",
        ACCT,
        DEV,
        Platform::Linux,
        "Laptop",
        SignAlg::Ed25519,
        signer.public_key(),
    );
    let cfg = ClientConfig::new("linux/0.0.0", Arc::new(|| 1_000));
    let mut c = Client::new(fake.clone(), signer, cfg, state);
    c.session = Some(SessionToken {
        session_id: SessionId::from_bytes([5; 16]),
        token: Some(SecretString::from_str_copy("pvs1.synthetic")),
        kind: SessionKind::Mp,
        token_expires_at: i64::MAX,
        absolute_expires_at: i64::MAX,
        next_challenge: [0; 32],
        account_state: AccountState::Active,
    });
    c.keys = Some(UnlockKeys {
        kdf: KdfParams::new(65_536, 3, [0; 16]),
        kek: Kek::from_secret(SecretArray::from_array([3; 32])),
        auth_key: with_auth_key.then(|| AuthKey::from_secret(SecretArray::from_array([4; 32]))),
    });
    c
}

fn header<'a>(r: &'a Seen, name: &str) -> Option<&'a str> {
    r.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn last(fake: &Fake) -> Seen {
    fake.seen.lock().unwrap().last().unwrap().clone()
}

fn device_sig_ok(c: &Client<Fake, SoftwareSigner>, r: &Seen, op: OpCode, target: OpTarget) {
    let body = r.body.clone().unwrap_or_default();
    let m =
        DeviceOpMessage::new(SignAlg::Ed25519, op, CHALLENGE, ACCT, DEV, target, &body).unwrap();
    let sig = decode_b64url(header(r, "pvault-device-sig").unwrap()).unwrap();
    let pk = DevicePublicKey::from_bytes(SignAlg::Ed25519, &c.signer.public_key()).unwrap();
    m.verify(&pk, &sig).unwrap();
}

/// Runs a future to completion on this thread (the fake transport never waits).
fn block<F: core::future::Future>(f: F) -> F::Output {
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let mut f = core::pin::pin!(f);
    loop {
        if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

#[test]
fn approve_with_the_approval_key() {
    super::keyless::test_keyless::force(true);
    let fake = Fake::default();
    let mut c = client(&fake, false);
    let key = approval_key();
    let id = ApprovalId::from_bytes([7; 16]);
    let code = ApprovalCode::parse("7Q2M-9XKD").unwrap();
    block(c.approve(id, &code, Confirm::ApprovalKey(&key))).unwrap_err(); // Ed25519 device: refused
    assert!(
        fake.seen.lock().unwrap().is_empty(),
        "refused before sending"
    );
}

#[test]
fn a_strict_build_refuses_keyless_calls() {
    if crate::policy::COMPILED.allow_keyless {
        return;
    }
    let fake = Fake::default();
    let mut c = client(&fake, true);
    let code = ApprovalCode::parse("7Q2M-9XKD").unwrap();
    let id = ApprovalId::from_bytes([7; 16]);
    assert_eq!(
        block(c.approve(id, &code, Confirm::MasterPassword)),
        Err(Error::KeylessNotAllowed)
    );
    assert_eq!(block(c.deny(id)), Err(Error::KeylessNotAllowed));
    assert_eq!(
        block(c.actions(true)).unwrap_err(),
        Error::KeylessNotAllowed
    );
    assert!(fake.seen.lock().unwrap().is_empty(), "nothing sent");
}

#[test]
fn approve_shapes() {
    super::keyless::test_keyless::force(true);
    // A P-256 device key is needed to approve (crypto §26.2): use the test approval key's curve
    // through a wrapper DeviceSigner.
    struct P256Device(TestApprovalKey);
    impl DeviceSigner for P256Device {
        fn sign_alg(&self) -> SignAlg {
            SignAlg::P256
        }
        fn public_key(&self) -> Vec<u8> {
            ApprovalSigner::public_key(&self.0).to_vec()
        }
        fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
            block(ApprovalSigner::sign_async(&self.0, message))
        }
    }
    let fake = Fake::default();
    let dev = P256Device(TestApprovalKey(
        p256::ecdsa::SigningKey::from_slice(&[0x17; 32]).unwrap(),
    ));
    let state = DeviceState::new(
        "owner",
        ACCT,
        DEV,
        Platform::Android,
        "Phone",
        SignAlg::P256,
        dev.public_key(),
    );
    let cfg = ClientConfig::new("android/0.0.0", Arc::new(|| 1_000));
    let mut c = Client::new(fake.clone(), dev, cfg, state);
    c.session = client(&fake, false).session.take();
    c.keys = Some(UnlockKeys {
        kdf: KdfParams::new(65_536, 3, [0; 16]),
        kek: Kek::from_secret(SecretArray::from_array([3; 32])),
        auth_key: Some(AuthKey::from_secret(SecretArray::from_array([4; 32]))),
    });

    let key = approval_key();
    let id = ApprovalId::from_bytes([7; 16]);
    let code = ApprovalCode::parse("7q2m-9xkd").unwrap();
    block(c.approve(id, &code, Confirm::ApprovalKey(&key))).unwrap();
    let r = last(&fake);
    assert_eq!(r.path, format!("/v1/approvals/{id}/approve"));
    let body = r.body.clone().unwrap();
    assert_eq!(body, br#"{"code":"7Q2M9XKD"}"#);
    // The approval signature: device-approval over the same challenge and body (crypto §26.5).
    let asig = decode_b64url(header(&r, "pvault-approval-sig").unwrap()).unwrap();
    let m = DeviceApprovalMessage::new(
        OpCode::ApprovalApprove,
        CHALLENGE,
        ACCT,
        DEV,
        OpTarget::Approval(id),
        &body,
    )
    .unwrap();
    let pk = P256PublicKey::from_sec1_uncompressed(&key.public_key()).unwrap();
    m.verify(&pk, &asig).unwrap();
    assert_eq!(
        decode_b64url_array::<32>(header(&r, "pvault-challenge").unwrap()).unwrap(),
        CHALLENGE
    );

    // MP factor: auth_key in the body, no approval header.
    block(c.approve(id, &code, Confirm::MasterPassword)).unwrap();
    let r = last(&fake);
    let v: Value = serde_json::from_slice(r.body.as_deref().unwrap()).unwrap();
    assert_eq!(v["code"], "7Q2M9XKD");
    assert!(v["auth_key"].is_string());
    assert!(header(&r, "pvault-approval-sig").is_none());

    // Cancel: op 0x0D, target the action.
    let aid = ActionId::from_bytes([8; 16]);
    block(c.cancel_action(aid, Confirm::ApprovalKey(&key))).unwrap();
    let r = last(&fake);
    assert_eq!(r.path, format!("/v1/actions/{aid}/cancel"));
    assert_eq!(r.body.as_deref(), Some(&b"{}"[..]));
    assert!(header(&r, "idempotency-key").is_some());

    // Start a revoke: 202 {action}.
    let action = json!({
        "action_id": encode_b64url(&[9; 16]), "kind": "revoke", "target": encode_b64url(&[3; 16]),
        "state": "pending", "started_at": 1, "not_before": 2, "claim_until": null,
        "started_by": {"device_id": encode_b64url(DEV.as_bytes()), "name": "Phone", "platform": "android"},
        "summary": {}, "ended_at": null, "ended_by_device": null
    });
    *fake.answer.lock().unwrap() = Some((202, json!({ "action": action })));
    let a = block(c.start_revoke(DeviceId::from_bytes([3; 16]), None)).unwrap();
    assert_eq!(a.kind(), Some(ActionKind::Revoke));
    let v: Value = serde_json::from_slice(last(&fake).body.as_deref().unwrap()).unwrap();
    assert!(v["auth_key"].is_string());

    // Policy: 202 = started, 200 = applied.
    *fake.answer.lock().unwrap() = Some((202, json!({ "action": action })));
    assert!(matches!(
        block(c.set_account_policy(None, Some(3600))).unwrap(),
        Outcome::Started(_)
    ));
    *fake.answer.lock().unwrap() = Some((200, json!({ "action_delay_s": 172_800 })));
    assert!(matches!(
        block(c.set_account_policy(None, Some(172_800))).unwrap(),
        Outcome::Applied(_)
    ));
}

#[test]
fn claim_injects_the_action_id_until_accepted() {
    super::keyless::test_keyless::force(true);
    let fake = Fake::default();
    let mut c = client(&fake, true);
    let mut ready: Action = serde_json::from_value(json!({
        "action_id": encode_b64url(&[0xaa; 16]), "kind": "kit_regen", "target": null,
        "state": "ready", "started_at": 1, "not_before": 2, "claim_until": 3,
        "started_by": {"device_id": encode_b64url(DEV.as_bytes()), "name": "Laptop", "platform": "linux"}
    }))
    .unwrap();
    c.claim_action(&ready).unwrap();
    let send = |c: &Client<Fake, SoftwareSigner>| {
        block(c.op_call(
            Method::Post,
            "/v1/account/recovery-kit",
            br#"{"x":1}"#.to_vec(),
            OpCode::RecoveryKit,
            OpTarget::None,
        ))
    };
    let prefix = format!("{{\"action_id\":\"{}\",", encode_b64url(&[0xaa; 16]));
    // Another op doesn't take it.
    *fake.answer.lock().unwrap() = Some((200, json!({ "mp_max_age_s": 3600 })));
    block(c.set_policy(3600)).unwrap();
    assert!(!last(&fake).body.unwrap().starts_with(b"{\"action_id\""));
    // A refused request keeps the claim for the retry.
    *fake.answer.lock().unwrap() = Some((
        409,
        json!({"error": {"code": "conflict", "message": "x", "retry_after_s": null, "details": null}}),
    ));
    assert!(send(&c).is_err());
    assert!(last(&fake).body.unwrap().starts_with(prefix.as_bytes()));
    // Accepted: the signed body carries it.
    *fake.answer.lock().unwrap() = Some((200, json!({})));
    send(&c).unwrap();
    let r = last(&fake);
    assert!(r.body.clone().unwrap().starts_with(prefix.as_bytes()));
    device_sig_ok(&c, &r, OpCode::RecoveryKit, OpTarget::None);
    // Then it is gone.
    *fake.answer.lock().unwrap() = Some((200, json!({})));
    send(&c).unwrap();
    assert!(!last(&fake).body.unwrap().starts_with(b"{\"action_id\""));
    // Only this device's ready claims, of the kinds claimed this way.
    ready.state = ActionState::Pending;
    assert!(c.claim_action(&ready).is_err());
    ready.state = ActionState::Ready;
    ready.kind_name = "policy".into();
    assert!(c.claim_action(&ready).is_err());
    ready.kind_name = "kit_regen".into();
    ready.started_by.device_id = DeviceId::from_bytes([3; 16]);
    assert!(c.claim_action(&ready).is_err());
}

#[test]
fn this_build_refuses_keyless_unless_allowed() {
    let r = super::keyless::check_keyless_allowed(SignAlg::P256);
    if crate::policy::COMPILED.allow_keyless {
        assert!(r.is_ok());
        assert_eq!(
            super::keyless::check_keyless_allowed(SignAlg::Ed25519),
            Err(Error::HardwareKeyRequired)
        );
    } else {
        assert_eq!(r, Err(Error::KeylessNotAllowed));
    }
}

#[test]
fn strict_build_sends_the_client_policy_header() {
    let fake = Fake::default();
    let c = client(&fake, true);
    block(c.devices()).ok();
    let r = last(&fake);
    let want = crate::policy::COMPILED
        .client_policy_header()
        .map(|(_, v)| v);
    assert_eq!(header(&r, "pvault-client-policy"), want);
}

// --- IP-4 Q3: the keyless loosening of the signed account policy -------------------------------

fn policy_action(by: DeviceId, state: &str, hash: &[u8; 32]) -> Action {
    serde_json::from_value(json!({
        "action_id": encode_b64url(&[0xbb; 16]), "kind": "policy", "target": null,
        "state": state, "started_at": 1, "not_before": 2, "claim_until": 3,
        "started_by": {"device_id": encode_b64url(by.as_bytes()), "name": "Laptop", "platform": "linux"},
        "summary": {"params_hash": encode_b64url(hash)}
    }))
    .unwrap()
}

fn idle(s: u32) -> crate::policy::AccountPolicy {
    let mut p = crate::policy::AccountPolicy::default();
    p.idle_lock_s = Some(s);
    p
}

fn looser() -> crate::policy::AccountPolicy {
    idle(600)
}

#[test]
fn policy_claim_matches_the_started_hash() {
    let current = crate::policy::AccountPolicy::successor(None, &idle(300));
    let intended = crate::policy::AccountPolicy::successor(Some(&current), &looser());
    let a = policy_action(DEV, "ready", &intended.params_hash());
    let next = super::policy_claim_record(Some(&current), &looser(), &a, &DEV).unwrap();
    assert_eq!(next.loosened_by_action, Some([0xbb; 16]));
    assert_eq!(next.params_hash(), intended.params_hash());
    assert_eq!(next.revision, Some(2));
}

#[test]
fn policy_claim_refuses_other_fields() {
    let intended = crate::policy::AccountPolicy::successor(None, &looser());
    let a = policy_action(DEV, "ready", &intended.params_hash());
    let other = idle(900);
    assert!(super::policy_claim_record(None, &other, &a, &DEV).is_err());
}

#[test]
fn policy_claim_refuses_another_devices_action() {
    let intended = crate::policy::AccountPolicy::successor(None, &looser());
    let a = policy_action(
        DeviceId::from_bytes([3; 16]),
        "ready",
        &intended.params_hash(),
    );
    assert!(super::policy_claim_record(None, &looser(), &a, &DEV).is_err());
}

#[test]
fn policy_claim_refuses_an_action_not_ready() {
    let intended = crate::policy::AccountPolicy::successor(None, &looser());
    let a = policy_action(DEV, "pending", &intended.params_hash());
    assert!(super::policy_claim_record(None, &looser(), &a, &DEV).is_err());
}

#[test]
fn policy_loosening_start_sends_the_hash() {
    super::keyless::test_keyless::force(true);
    let fake = Fake::default();
    let mut c = client(&fake, true);
    let intended = crate::policy::AccountPolicy::successor(None, &looser());
    *fake.answer.lock().unwrap() = Some((
        202,
        json!({"action": {
            "action_id": encode_b64url(&[0xbb; 16]), "kind": "policy", "target": null,
            "state": "pending", "started_at": 1, "not_before": 2, "claim_until": 3,
            "started_by": {"device_id": encode_b64url(DEV.as_bytes()), "name": "Laptop", "platform": "linux"},
            "summary": {"params_hash": encode_b64url(&intended.params_hash())}
        }}),
    ));
    let a = block(c.start_policy_loosening(&intended)).unwrap();
    assert_eq!(a.kind_name, "policy");
    let r = last(&fake);
    assert_eq!(r.path, "/v1/account/policy");
    let body: Value = serde_json::from_slice(&r.body.clone().unwrap()).unwrap();
    assert_eq!(
        body["params_hash"].as_str().unwrap(),
        encode_b64url(&intended.params_hash())
    );
    assert!(body["auth_key"].is_string());
    // The device-op target is the same hash (IP-4: the action is bound to this record).
    device_sig_ok(
        &c,
        &r,
        OpCode::AccountPolicy,
        OpTarget::ParamsHash(intended.params_hash()),
    );
    // A 200 (applied at once) is refused: a loosening is always delayed.
    *fake.answer.lock().unwrap() = Some((200, json!({})));
    assert!(block(c.start_policy_loosening(&intended)).is_err());
}

fn device_json() -> Value {
    json!({
        "device_id": encode_b64url(DEV.as_bytes()), "name": "Phone", "platform": "android",
        "enrolled_at": 1, "quick_unlock": true, "current": true
    })
}

fn paths(fake: &Fake) -> Vec<String> {
    fake.seen
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.path.clone())
        .collect()
}

/// IP-6: the evidence is made over the request's own `op` challenge (api rows 66/69: Android Key
/// Attestation and App Attest bind to it). The core fetches the challenge first, hands exactly it
/// to the platform before anything else is sent, and signs the request over that same challenge.
#[test]
fn approval_key_evidence_is_made_over_the_request_challenge() {
    use super::keyless::{AndroidKeyEvidence, Attestation};
    super::keyless::test_keyless::force(true);
    let fake = Fake::default();
    let mut c = client(&fake, true);
    *fake.answer.lock().unwrap() = Some((200, device_json()));
    let probe = fake.clone();
    let out = block(c.register_approval_key_bound(|challenge| {
        // Only the challenge has been asked for so far.
        assert_eq!(paths(&probe), ["/v1/auth/challenge"]);
        assert_eq!(challenge, CHALLENGE);
        // A platform generates the key with `setAttestationChallenge(challenge)` here.
        let att = Attestation::AndroidKey(AndroidKeyEvidence {
            sign_key_chain: vec![challenge.to_vec()],
            approval_key_chain: Some(vec![challenge.to_vec()]),
        });
        async move { Ok((approval_key(), Some(att))) }
    }))
    .unwrap();
    assert!(matches!(out, Outcome::Applied(_)));
    assert_eq!(paths(&fake).len(), 2, "one challenge, one request");
    let r = last(&fake);
    assert!(r.path.ends_with("/approval-key"));
    device_sig_ok(&c, &r, OpCode::ApprovalKey, OpTarget::Device(DEV));
    let body: Value = serde_json::from_slice(r.body.as_ref().unwrap()).unwrap();
    assert_eq!(body["attestation"]["format"], "android-key");
    // The proof of possession is over the same challenge.
    let key = approval_key();
    let msg = crate::device::ApprovalKeyMessage::new(
        P256PublicKey::from_sec1_uncompressed(&key.public_key()).unwrap(),
        CHALLENGE,
        ACCT,
        DEV,
        DevicePublicKey::from_bytes(SignAlg::Ed25519, &c.signer.public_key()).unwrap(),
    );
    let sig: [u8; 64] = decode_b64url_array(body["approval_key_sig"].as_str().unwrap()).unwrap();
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&key.public_key()).unwrap();
    use p256::ecdsa::signature::Verifier as _;
    vk.verify(
        &msg.encode(),
        &p256::ecdsa::Signature::from_slice(&sig).unwrap(),
    )
    .unwrap();
}

/// IP-6: row 69 the same way; a failing platform sends nothing after the challenge.
#[test]
fn device_evidence_is_made_over_the_request_challenge() {
    use super::keyless::{AndroidKeyEvidence, Attestation};
    let fake = Fake::default();
    let mut c = client(&fake, true);
    *fake.answer.lock().unwrap() = Some((200, device_json()));
    let mut got = None;
    block(c.attest_device_bound(|challenge| {
        got = Some(challenge);
        async move {
            Ok(Attestation::AndroidKey(AndroidKeyEvidence {
                sign_key_chain: vec![challenge.to_vec()],
                approval_key_chain: None,
            }))
        }
    }))
    .unwrap();
    assert_eq!(got, Some(CHALLENGE));
    let r = last(&fake);
    assert!(r.path.ends_with("/attest"));
    device_sig_ok(&c, &r, OpCode::Attest, OpTarget::Device(DEV));

    let fake = Fake::default();
    let mut c = client(&fake, true);
    let e = block(c.attest_device_bound(|_| async { Err(Error::Protocol("no key")) }));
    assert_eq!(e.unwrap_err(), Error::Protocol("no key"));
    assert_eq!(paths(&fake), ["/v1/auth/challenge"]);
}
