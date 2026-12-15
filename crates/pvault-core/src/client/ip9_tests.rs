//! IP-9 review fixes in the client flows (core): the new-password floor (M1), a device's own
//! policy write checked for loosening (L3), the native-device rule (L10), the ended-notice window
//! with server times (L9) and the key-swap marker (L11). A scripted fake server answers by path.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::state::{SessionToken, UnlockKeys};
use super::*;
use crate::device::{SessionId, SignAlg, StepUpPurpose};
use crate::encoding::{AccountId, DeviceId, encode_b64url};
use crate::kdf::{AuthKey, KdfParams, Kek};
use crate::policy::{AccountPolicy, RememberedPolicy};
use crate::secret::{SecretArray, SecretString};

const ACCT: AccountId = AccountId::from_bytes([1; 16]);
const DEV: DeviceId = DeviceId::from_bytes([2; 16]);
const OTHER: DeviceId = DeviceId::from_bytes([3; 16]);
const EV: [u8; 16] = [0xe1; 16];

type Script = Arc<dyn Fn(&str) -> (u16, Value) + Send + Sync>;

#[derive(Clone)]
struct Fake {
    script: Script,
    paths: Arc<Mutex<Vec<String>>>,
}

impl Transport for Fake {
    async fn send(&self, req: Request) -> core::result::Result<Response, TransportError> {
        self.paths.lock().unwrap().push(req.path.clone());
        let (status, v) = if req.path == "/v1/auth/challenge" {
            (200, json!({ "challenge": encode_b64url(&[0xc7; 32]) }))
        } else {
            (self.script)(&req.path)
        };
        Ok(Response {
            status,
            headers: vec![],
            body: serde_json::to_vec(&v).unwrap(),
        })
    }
}

fn fake(script: impl Fn(&str) -> (u16, Value) + Send + Sync + 'static) -> Fake {
    Fake {
        script: Arc::new(script),
        paths: Arc::default(),
    }
}

fn client(fake: &Fake, platform: Platform) -> Client<Fake, SoftwareSigner> {
    let signer = SoftwareSigner::from_seed(crate::sig::Ed25519Seed::from_secret(
        SecretArray::from_array([9; 32]),
    ))
    .unwrap();
    let state = DeviceState::new(
        "alice",
        ACCT,
        DEV,
        platform,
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
        auth_key: Some(AuthKey::from_secret(SecretArray::from_array([4; 32]))),
    });
    c
}

fn remember(c: &mut Client<Fake, SoftwareSigner>, p: AccountPolicy) {
    c.device.remembered_policy = Some(
        RememberedPolicy {
            revision: 1,
            hash: p.record_hash(),
            values: p,
        }
        .to_bytes(),
    );
}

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

fn nothing(_: &str) -> (u16, Value) {
    (404, json!({"error": {"code": "not_found", "message": ""}}))
}

// --- M1 ---------------------------------------------------------------------------------------------

#[test]
fn the_new_password_floor_is_raised_by_the_signed_policy() {
    let f = fake(nothing);
    let mut c = client(&f, Platform::Linux);
    let compiled = crate::strength::compiled_min_bits_u32();
    assert_eq!(c.new_mp_min_bits(), compiled);
    let r = c.new_kdf_record(None, None).unwrap();
    assert_eq!(r.new_mp_min_bits(), Some(compiled));
    let mut p = AccountPolicy::default();
    p.mp_min_bits = Some(100);
    remember(&mut c, p);
    assert_eq!(c.new_mp_min_bits(), 100.max(compiled));
    let raised = c.new_kdf_record(None, None).unwrap();
    assert_eq!(raised.new_mp_min_bits(), Some(100.max(compiled)));
    // A value above the option's range (80–128) is ignored, as `effective` does.
    let mut silly = AccountPolicy::default();
    silly.mp_min_bits = Some(200);
    remember(&mut c, silly);
    assert_eq!(c.new_mp_min_bits(), compiled);
}

#[test]
fn an_mp_change_refuses_a_record_without_the_rule_before_sending() {
    let f = fake(nothing);
    let mut c = client(&f, Platform::Linux);
    let mut p = AccountPolicy::default();
    p.mp_min_bits = Some(100);
    remember(&mut c, p);
    let raw = crate::kdf::new_record_for_signup_or_change(
        &ACCT,
        crate::kdf::DEFAULT_M_KIB,
        crate::kdf::DEFAULT_T,
        Some(&KdfParams::new(65_536, 3, [0; 16])),
        &mut crate::rng::OsRng,
    )
    .unwrap();
    let key = || AuthKey::from_secret(SecretArray::from_array([6; 32]));
    let kek = || Kek::from_secret(SecretArray::from_array([7; 32]));
    let e = block(c.change_master_password(&raw, key(), kek())).unwrap_err();
    assert!(matches!(e, Error::Protocol(_)), "{e:?}");
    // A record made under a lower floor (before the raise) is refused as well.
    let low = raw.clone().with_new_mp_rule(80, "alice");
    let e = block(c.change_master_password(&low, key(), kek())).unwrap_err();
    assert!(matches!(e, Error::Protocol(_)), "{e:?}");
    assert!(f.paths.lock().unwrap().is_empty(), "nothing was sent");
}

// --- L3 ---------------------------------------------------------------------------------------------

fn idle(s: u32) -> AccountPolicy {
    let mut p = AccountPolicy::default();
    p.idle_lock_s = Some(s);
    p
}

fn event_script(device: DeviceId, kind: &'static str, target: Vec<u8>) -> Fake {
    fake(move |path| {
        if path == format!("/v1/account/events/{}", encode_b64url(&EV)) {
            (
                200,
                json!({"event_id": encode_b64url(&EV), "kind": kind,
                    "target": encode_b64url(&target), "at": 1,
                    "device_id": encode_b64url(device.as_bytes()), "purpose": "policy",
                    "nonce": encode_b64url(&[0x55; 32]), "assertion": {}}),
            )
        } else {
            nothing(path)
        }
    })
}

#[test]
fn an_own_write_that_loosens_without_evidence_is_refused_before_sending() {
    let f = fake(nothing);
    let mut c = client(&f, Platform::Linux);
    remember(&mut c, idle(300));
    let e = block(c.write_account_policy(&idle(600))).unwrap_err();
    assert!(matches!(e, Error::PolicyLooseningUnproven), "{e:?}");
    assert_eq!(e.code(), "policy_loosening_unproven");
    assert!(f.paths.lock().unwrap().is_empty());
    // A tightening needs nothing: it gets past the check (and fails later here: no vault).
    let e = block(c.write_account_policy(&idle(120))).unwrap_err();
    assert!(!matches!(e, Error::PolicyLooseningUnproven), "{e:?}");
}

#[test]
fn an_own_write_cites_this_devices_step_up_for_exactly_this_record() {
    let mut fields = idle(600);
    fields.loosened_by_action = Some(EV);
    // The step-up's target is the record's params_hash (crypto §8.2).
    let probe = client(&fake(nothing), Platform::Linux);
    let hash = probe
        .intended_account_policy(&fields)
        .unwrap()
        .params_hash();
    let run = |device: DeviceId, target: Vec<u8>, platform: Platform| {
        let f = event_script(device, crate::policy::POLICY_STEP_UP_EVENT, target);
        let mut c = client(&f, platform);
        remember(&mut c, idle(300));
        let e = block(c.write_account_policy(&fields)).unwrap_err();
        let asked = f
            .paths
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.contains("/v1/account/events/"));
        (e, asked)
    };
    // This device's own step-up for this record: the check passes (the commit then fails: no vault).
    let (e, asked) = run(DEV, hash.to_vec(), Platform::Linux);
    assert!(asked);
    assert!(!matches!(e, Error::PolicyLooseningUnproven), "{e:?}");
    // Another device's event, another record's step-up, or a writer that isn't a native app: refused.
    for (dev, target, platform) in [
        (OTHER, hash.to_vec(), Platform::Linux),
        (DEV, vec![0; 32], Platform::Linux),
        (DEV, hash.to_vec(), Platform::Extension),
    ] {
        let (e, _) = run(dev, target, platform);
        assert!(matches!(e, Error::PolicyLooseningUnproven), "{e:?}");
    }
}

// --- L10, L9 ----------------------------------------------------------------------------------------

fn device(id: DeviceId, platform: &str, enrolled_at: i64) -> DeviceInfo {
    DeviceInfo {
        device_id: id,
        name: "D".into(),
        platform: platform.into(),
        enrolled_at,
        last_seen_at: None,
        last_seen_node: None,
        last_mp_login_at: None,
        quick_unlock: false,
        revoked_at: None,
        revoke_reason: None,
        current: false,
        sign_alg: Some(SignAlg::P256.code()),
        key_fingerprint: None,
        attested: None,
        approval_key: None,
        approval_pk_sha256: None,
    }
}

#[test]
fn only_a_known_native_platform_is_senior() {
    for (platform, senior) in [
        ("linux", true),
        ("cli", true),
        ("android", true),
        ("ios", true),
        ("macos", true),
        ("windows", true),
        ("extension", false),
        ("web", false),
        ("plan9", false),
        ("", false),
        ("Linux", false),
    ] {
        let list = [device(OTHER, platform, 1), device(DEV, "linux", 2)];
        assert_eq!(is_senior(&list, &OTHER, &DEV), senior, "{platform:?}");
        assert_eq!(Platform::is_native_name(platform), senior, "{platform:?}");
    }
}

fn ended(at: i64) -> Action {
    Action {
        action_id: crate::encoding::ActionId::from_bytes([0xbb; 16]),
        kind_name: "revoke".into(),
        target: None,
        state: ActionState::Cancelled,
        started_at: 1,
        not_before: 2,
        claim_until: None,
        started_by: ActionDevice {
            device_id: OTHER,
            name: String::new(),
            platform: "linux".into(),
        },
        summary: Value::Null,
        ended_at: Some(at),
        ended_by_device: None,
        end_reason: Some("key_added".into()),
    }
}

#[test]
fn ended_notices_take_any_server_time() {
    let now = 10 * ENDED_NOTICE_MS;
    let list = [
        ended(i64::MIN),
        ended(i64::MAX),
        ended(now - ENDED_NOTICE_MS - 1),
        ended(now - ENDED_NOTICE_MS),
        ended(now),
    ];
    let got: Vec<i64> = ended_notices(&list, &DEV, now)
        .iter()
        .filter_map(|a| a.ended_at)
        .collect();
    // A future end (clock skew) counts as now; the distant past is outside the window.
    assert_eq!(got, [i64::MAX, now - ENDED_NOTICE_MS, now]);
    assert!(ended_notices(&list, &DEV, i64::MIN).len() <= list.len());
}

// --- L11 --------------------------------------------------------------------------------------------

#[test]
fn approval_codes_wipe_themselves() {
    fn zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    zeroize_on_drop::<crate::device::ApprovalCode>();
}

// --- D95: the device's `approval_key` flag ----------------------------------------------------------

/// Additive: the rows 66/69 replies carry it (`device_json_ext`), the device list and an older
/// server don't.
#[test]
fn the_approval_key_flag_is_read_when_sent() {
    let base = json!({
        "device_id": encode_b64url(DEV.as_bytes()), "name": "D", "platform": "linux",
        "enrolled_at": 1, "quick_unlock": false, "current": true
    });
    let absent: DeviceInfo = serde_json::from_value(base.clone()).unwrap();
    assert_eq!(absent.approval_key, None);
    for flag in [true, false] {
        let mut v = base.clone();
        v["approval_key"] = json!(flag);
        let d: DeviceInfo = serde_json::from_value(v).unwrap();
        assert_eq!(d.approval_key, Some(flag));
    }
}

/// D99: a reply names the registered approval key by its SHA-256. Only a matching hash says the
/// local key is the registered one; another key's hash, or no hash (the device list, an older
/// server), never does.
#[test]
fn the_registered_approval_key_is_named_by_its_hash() {
    use sha2::{Digest, Sha256};
    let mine = [0x04; 65];
    let other = [0x05; 65];
    let base = json!({
        "device_id": encode_b64url(DEV.as_bytes()), "name": "D", "platform": "linux",
        "enrolled_at": 1, "quick_unlock": false, "current": true, "approval_key": true
    });
    let absent: DeviceInfo = serde_json::from_value(base.clone()).unwrap();
    assert_eq!(absent.approval_pk_sha256, None);
    assert!(!absent.registered_approval_key_is(&mine));
    let mut v = base.clone();
    v["approval_pk_sha256"] = json!(encode_b64url(&Sha256::digest(mine)));
    let named: DeviceInfo = serde_json::from_value(v).unwrap();
    assert!(named.registered_approval_key_is(&mine));
    assert!(!named.registered_approval_key_is(&other));
    let mut v = base;
    v["approval_pk_sha256"] = json!(encode_b64url(&[0u8; 16]));
    let short: DeviceInfo = serde_json::from_value(v).unwrap();
    assert!(!short.registered_approval_key_is(&mine));
}

// --- IP-9 weakness 1 (D97): the step-up challenge is recomputed by the client ------------------------

fn stepup_answer(
    nonce: Option<[u8; 32]>,
    challenge: [u8; 32],
    purpose: &str,
) -> impl Fn(&str) -> (u16, Value) + Send + Sync + 'static {
    let purpose = purpose.to_owned();
    move |path| {
        assert_eq!(path, "/v1/stepup/begin");
        let mut cer = json!({
            "ceremony_id": encode_b64url(&[0x0c; 16]),
            "kind": "stepup",
            "purpose": purpose,
            "options": { "publicKey": { "challenge": encode_b64url(&challenge), "rpId": "vault.example.com" } },
            "expires_at": 2_000,
        });
        if let Some(n) = nonce {
            cer["stepup_nonce"] = json!(encode_b64url(&n));
        }
        (200, json!({ "ceremony": cer }))
    }
}

fn derived(nonce: &[u8; 32], purpose: StepUpPurpose, target: &[u8]) -> [u8; 32] {
    crate::device::stepup_challenge(nonce, purpose, target, &ACCT, &DEV)
}

#[test]
fn a_stepup_for_what_was_asked_is_accepted() {
    let n = [0x5a; 32];
    let target = OTHER.as_bytes().to_vec();
    let ch = derived(&n, StepUpPurpose::Revoke, &target);
    let f = fake(stepup_answer(Some(n), ch, "revoke"));
    let mut c = client(&f, Platform::Linux);
    let cer = block(c.begin_stepup(StepUpPurpose::Revoke, Some(&target))).unwrap();
    assert_eq!(cer.purpose.as_deref(), Some("revoke"));
}

#[test]
fn a_stepup_challenge_for_another_target_is_refused() {
    let n = [0x5a; 32];
    let asked = OTHER.as_bytes().to_vec();
    // The server derived the challenge for revoking this very device instead.
    let ch = derived(&n, StepUpPurpose::Revoke, DEV.as_bytes());
    let f = fake(stepup_answer(Some(n), ch, "revoke"));
    let mut c = client(&f, Platform::Linux);
    let e = block(c.begin_stepup(StepUpPurpose::Revoke, Some(&asked))).unwrap_err();
    assert!(matches!(e, Error::StepUpMismatch), "{e:?}");
    assert_eq!(e.code(), "stepup_challenge_mismatch");
}

#[test]
fn a_stepup_challenge_for_another_purpose_is_refused() {
    let n = [0x5a; 32];
    // Labelled as an MP change but derived for a key removal (the touch would remove a key).
    let ch = derived(&n, StepUpPurpose::KeyRemove, b"k");
    let f = fake(stepup_answer(Some(n), ch, "mp_change"));
    let mut c = client(&f, Platform::Linux);
    let e = block(c.begin_stepup(StepUpPurpose::MpChange, None)).unwrap_err();
    assert!(matches!(e, Error::StepUpMismatch), "{e:?}");
    // And a ceremony labelled with another purpose than asked.
    let ch = derived(&n, StepUpPurpose::MpChange, &[]);
    let f = fake(stepup_answer(Some(n), ch, "key_remove"));
    let mut c = client(&f, Platform::Linux);
    let e = block(c.begin_stepup(StepUpPurpose::MpChange, None)).unwrap_err();
    assert!(matches!(e, Error::StepUpMismatch), "{e:?}");
}

#[test]
fn a_stepup_without_its_nonce_or_with_a_free_challenge_is_refused() {
    let n = [0x5a; 32];
    let ch = derived(&n, StepUpPurpose::MpChange, &[]);
    // A server before D97 (no nonce): fail closed.
    let f = fake(stepup_answer(None, ch, "mp_change"));
    let mut c = client(&f, Platform::Linux);
    let e = block(c.begin_stepup(StepUpPurpose::MpChange, None)).unwrap_err();
    assert!(matches!(e, Error::StepUpMismatch), "{e:?}");
    // A nonce, but a challenge not derived from it.
    let f = fake(stepup_answer(Some(n), [0x77; 32], "mp_change"));
    let mut c = client(&f, Platform::Linux);
    let e = block(c.begin_stepup(StepUpPurpose::MpChange, None)).unwrap_err();
    assert!(matches!(e, Error::StepUpMismatch), "{e:?}");
}

/// D97 review F3: a `key_remove` step-up must be answered by another key. A server that lists the
/// key being removed (or no key at all) is refused before any touch; only the explicit downgrade
/// asks for exactly that key.
#[test]
fn a_key_remove_stepup_must_not_allow_the_removed_key() {
    let n = [0x5a; 32];
    let gone = vec![0x0d; 20];
    let other = vec![0x0e; 20];
    let ch = derived(&n, StepUpPurpose::KeyRemove, &gone);
    let with_allow = |ids: &[&Vec<u8>]| {
        let answer = stepup_answer(Some(n), ch, "key_remove");
        let allow: Vec<Value> = ids
            .iter()
            .map(|id| json!({"type": "public-key", "id": encode_b64url(id)}))
            .collect();
        move |path: &str| {
            let (st, mut v) = answer(path);
            v["ceremony"]["options"]["publicKey"]["allowCredentials"] = json!(allow);
            (st, v)
        }
    };
    let run = |ids: &[&Vec<u8>], downgrade: bool| {
        let f = fake(with_allow(ids));
        let mut c = client(&f, Platform::Linux);
        if downgrade {
            block(c.begin_downgrade_stepup(&gone)).map(|_| ())
        } else {
            block(c.begin_stepup(StepUpPurpose::KeyRemove, Some(&gone))).map(|_| ())
        }
    };
    // Another key: fine.
    run(&[&other], false).unwrap();
    // The removed key listed (alone or among others), or no key at all: refused.
    for ids in [vec![&gone], vec![&other, &gone], vec![]] {
        let e = run(&ids, false).unwrap_err();
        assert!(matches!(e, Error::StepUpMismatch), "{e:?}");
    }
    // A ceremony without a list at all: refused too.
    let f = fake(stepup_answer(Some(n), ch, "key_remove"));
    let mut c = client(&f, Platform::Linux);
    let e = block(c.begin_stepup(StepUpPurpose::KeyRemove, Some(&gone))).unwrap_err();
    assert!(matches!(e, Error::StepUpMismatch), "{e:?}");
    // The downgrade: exactly the last key, nothing else.
    run(&[&gone], true).unwrap();
    for ids in [vec![&other], vec![&gone, &other], vec![]] {
        let e = run(&ids, true).unwrap_err();
        assert!(matches!(e, Error::StepUpMismatch), "{e:?}");
    }
}

// --- IP-9 weakness 4 (D97): the approval's peer comparison -------------------------------------------

fn approval_with(extra: Value) -> Approval {
    let mut v = json!({
        "approval_id": encode_b64url(&[0xa1; 16]),
        "kind": "enrol",
        "device": { "name": "new pc", "platform": "windows", "fingerprint": "1a2b 3c4d 5e6f 7a8b" },
        "peer": "laptop (100.64.0.10)",
        "created_at": 1,
        "expires_at": 600_001,
        "state": "waiting",
    });
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    serde_json::from_value(v).unwrap()
}

#[test]
fn an_approval_from_an_unknown_peer_carries_the_warning() {
    let same = approval_with(
        json!({ "viewer_peer": "laptop (100.64.0.10)", "same_peer": true, "peer_known": true }),
    );
    assert_eq!(same.peer_match(), PeerMatch::Same);
    assert_eq!(same.peer_warning(), None);
    let known = approval_with(json!({ "same_peer": false, "peer_known": true }));
    assert_eq!(known.peer_match(), PeerMatch::Known);
    assert_eq!(known.peer_warning(), None);
    let relay = approval_with(
        json!({ "viewer_peer": "iphone (100.64.0.11)", "same_peer": false, "peer_known": false }),
    );
    assert_eq!(relay.peer_match(), PeerMatch::Unknown);
    assert_eq!(relay.peer_warning(), Some(APPROVAL_PEER_WARNING));
    // A server before D97 doesn't say: warned like an unknown peer.
    let old = approval_with(json!({}));
    assert_eq!(old.viewer_peer, None);
    assert_eq!(old.peer_match(), PeerMatch::NotReported);
    assert_eq!(old.peer_warning(), Some(APPROVAL_PEER_WARNING));
}

// --- D97 review follow-ups: removal evidence found and checked by the core -------------------------

mod removal {
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer as _;
    use sha2::{Digest as _, Sha256};

    use super::*;
    use crate::client::trusted_keys::{MemoryTrustedKeyStore, add_trusted};
    use crate::policy::{KEY_REMOVE_EVENT, KeyEntry};

    const SIGNER: [u8; 2] = [7, 7];
    const GONE: [u8; 2] = [9, 9];
    const NONCE: [u8; 32] = [0x56; 32];

    fn sk(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    fn entry(seed: u8, added_by: DeviceId) -> KeyEntry {
        KeyEntry {
            public_key: crate::passkey::cose_key_es256(&sk(seed)),
            aaguid: [0; 16],
            added_at_ms: 1,
            added_by: *added_by.as_bytes(),
            removed_at_ms: None,
            evidence: None,
            removed_evidence: None,
        }
    }

    /// A `key_remove` step-up for `GONE`, made by `by` with the key of `seed`, by device `dev`.
    fn event(ev: [u8; 16], seed: u8, by: &[u8], dev: DeviceId) -> Value {
        let ch =
            crate::device::stepup_challenge(&NONCE, StepUpPurpose::KeyRemove, &GONE, &ACCT, &dev);
        let cdj = serde_json::to_vec(&json!({"type": "webauthn.get",
            "challenge": encode_b64url(&ch), "origin": "https://vault.example.com"}))
        .unwrap();
        let mut ad = Sha256::digest(crate::client::RP_ID.as_bytes()).to_vec();
        ad.push(0x05);
        ad.extend_from_slice(&[0, 0, 0, 2]);
        let mut msg = ad.clone();
        msg.extend_from_slice(&Sha256::digest(&cdj));
        let sig: p256::ecdsa::Signature = sk(seed).sign(&msg);
        json!({"event_id": encode_b64url(&ev), "kind": KEY_REMOVE_EVENT,
            "target": encode_b64url(&GONE), "at": 1,
            "device_id": encode_b64url(dev.as_bytes()), "purpose": "key_remove",
            "nonce": encode_b64url(&NONCE),
            "assertion": {"credential_id": encode_b64url(by),
                "authenticator_data": encode_b64url(&ad),
                "client_data_json": encode_b64url(&cdj),
                "signature": encode_b64url(sig.to_der().as_bytes())}})
    }

    fn devices(platform: &'static str) -> Value {
        json!([{"device_id": encode_b64url(OTHER.as_bytes()), "name": "D", "platform": platform,
            "enrolled_at": 1, "quick_unlock": false, "current": false}])
    }

    /// The server: `ids` for the lookup of `GONE`'s `key_remove` events, each event by id, the device
    /// list with OTHER on `platform`.
    fn server(events: Vec<([u8; 16], Value)>, platform: &'static str) -> Fake {
        fake(move |path| {
            if path
                == format!(
                    "/v1/account/events?kind=key_remove&target={}",
                    encode_b64url(&GONE)
                )
            {
                let ids: Vec<String> = events.iter().map(|(id, _)| encode_b64url(id)).collect();
                return (200, json!({ "event_ids": ids }));
            }
            for (id, v) in &events {
                if path == format!("/v1/account/events/{}", encode_b64url(id)) {
                    return (200, v.clone());
                }
            }
            if path == "/v1/devices" {
                return (200, devices(platform));
            }
            nothing(path)
        })
    }

    /// Remembered: SIGNER (seed 0x31) and GONE (seed 0x32), both active. `own_signer`: this device
    /// added SIGNER itself (so the seed trusts it); otherwise another device did.
    fn setup(f: &Fake, own_signer: bool) -> Client<Fake, SoftwareSigner> {
        let mut c = client(f, Platform::Linux);
        let mut p = AccountPolicy::default();
        p.security_keys.insert(
            SIGNER.to_vec(),
            entry(0x31, if own_signer { DEV } else { OTHER }),
        );
        p.security_keys.insert(GONE.to_vec(), entry(0x32, OTHER));
        remember(&mut c, p);
        c
    }

    /// D97 review F2: the backfill finds a gone key's `key_remove` event, newest first, and keeps
    /// the first that verifies: made with another key this device trusts (through its trusted set,
    /// not the server's list), by a native device of the account.
    #[test]
    fn the_backfill_finds_a_gone_keys_removal_evidence() {
        let good = [0xe2; 16];
        let forged = [0xe3; 16];
        let by_itself = [0xe4; 16];
        let gone = vec![GONE.to_vec()];
        let events = vec![
            // Newest: signed by a key nobody trusts.
            (forged, event(forged, 0x40, &SIGNER, OTHER)),
            // The removed key vouching for itself.
            (by_itself, event(by_itself, 0x32, &GONE, OTHER)),
            (good, event(good, 0x31, &SIGNER, OTHER)),
        ];
        let f = server(events.clone(), "linux");
        let mut c = setup(&f, true);
        let store = MemoryTrustedKeyStore::default();
        let got = block(c.find_removal_evidence(&store, &gone));
        assert_eq!(got.get(GONE.as_slice()), Some(&good));
        // The signer is in the list but this device doesn't trust it (another device added it, no
        // evidence): nothing is proven.
        let f = server(events.clone(), "linux");
        let mut c = setup(&f, false);
        let store = MemoryTrustedKeyStore::default();
        assert!(block(c.find_removal_evidence(&store, &gone)).is_empty());
        // Trusted through the device's trusted set instead: proven.
        let f = server(events.clone(), "linux");
        let mut c = setup(&f, false);
        let store = MemoryTrustedKeyStore::default();
        c.seed_trusted_if_missing(&store);
        add_trusted(
            &store,
            [(SIGNER.to_vec(), crate::passkey::cose_key_es256(&sk(0x31)))],
        );
        assert_eq!(
            block(c.find_removal_evidence(&store, &gone)).get(GONE.as_slice()),
            Some(&good)
        );
        // Made by a device that isn't a native app: nothing.
        let f = server(events.clone(), "extension");
        let mut c = setup(&f, true);
        let store = MemoryTrustedKeyStore::default();
        assert!(block(c.find_removal_evidence(&store, &gone)).is_empty());
        // No events at all, or nothing gone: nothing, and no lookups for nothing.
        let f = server(vec![], "linux");
        let mut c = setup(&f, true);
        let store = MemoryTrustedKeyStore::default();
        assert!(block(c.find_removal_evidence(&store, &gone)).is_empty());
        assert!(block(c.find_removal_evidence(&store, &[])).is_empty());
    }

    // --- an own write's key-list check (D97: commit_account_policy) ---------------------------------

    fn keyed(removed: Option<u64>) -> AccountPolicy {
        let mut p = AccountPolicy::default();
        let mut e = entry(0x31, DEV);
        e.removed_at_ms = removed;
        p.security_keys.insert(SIGNER.to_vec(), e);
        p
    }

    /// A device's own write may carry an unproven key removal (a recovery, a backfill), but never a
    /// dropped or rewritten entry: that is refused before anything is sent.
    #[test]
    fn an_own_write_may_remove_a_key_but_never_rewrite_the_list() {
        let run = |next: AccountPolicy| {
            let f = fake(nothing);
            let mut c = client(&f, Platform::Linux);
            remember(&mut c, keyed(None));
            let e = block(c.write_account_policy(&next)).unwrap_err();
            let sent = !f.paths.lock().unwrap().is_empty();
            (e, sent)
        };
        // Removal without evidence: passes the check (then fails later here: no vault).
        let (e, _) = run(keyed(Some(5)));
        assert!(!matches!(e, Error::PolicyLooseningUnproven), "{e:?}");
        // Dropped entry.
        let (e, sent) = run(AccountPolicy::default());
        assert!(matches!(e, Error::PolicyLooseningUnproven), "{e:?}");
        assert!(!sent);
        // Rewritten entry (another public key under the same id).
        let mut rewritten = keyed(None);
        rewritten
            .security_keys
            .get_mut(SIGNER.as_slice())
            .unwrap()
            .public_key = crate::passkey::cose_key_es256(&sk(0x33));
        let (e, sent) = run(rewritten);
        assert!(matches!(e, Error::PolicyLooseningUnproven), "{e:?}");
        assert!(!sent);
        // Un-removing a removed key.
        let f = fake(nothing);
        let mut c = client(&f, Platform::Linux);
        remember(&mut c, keyed(Some(5)));
        let e = block(c.write_account_policy(&keyed(None))).unwrap_err();
        assert!(matches!(e, Error::PolicyLooseningUnproven), "{e:?}");
    }

    /// D101 (review M1): this device's own downgrade write goes out although another key it marks
    /// removed has no proof (removed on another device, no event found); other devices alert. The
    /// downgrade still needs its own event, bound to a key that was active.
    #[test]
    fn an_own_downgrade_write_is_not_refused_for_another_unproven_removal() {
        let downgrade = |ev: [u8; 16], target: &[u8]| {
            json!({"event_id": encode_b64url(&ev), "kind": crate::policy::KEYLESS_DOWNGRADE_EVENT,
                "target": encode_b64url(target), "at": 1,
                "device_id": encode_b64url(DEV.as_bytes()), "purpose": "key_remove",
                "assertion": {}})
        };
        let run = |target: &'static [u8], cite: bool| {
            let f = fake(move |path| {
                if path == format!("/v1/account/events/{}", encode_b64url(&EV)) {
                    return (200, downgrade(EV, target));
                }
                nothing(path)
            });
            // Remembered: SIGNER and GONE active. The write: keyless, both removed, GONE without
            // evidence.
            let f2 = f.clone();
            let mut c = setup(&f2, true);
            let mut next = c.remembered_account_policy().unwrap().unwrap();
            next.security_mode = Some(crate::policy::SecurityMode::Keyless);
            next.loosened_by_action = cite.then_some(EV);
            for (id, e) in next.security_keys.iter_mut() {
                e.removed_at_ms = Some(5);
                if id.as_slice() == SIGNER {
                    e.removed_evidence = Some(EV);
                }
            }
            block(c.write_account_policy(&next)).unwrap_err()
        };
        // Passes the check (then fails later here: no vault).
        let e = run(&SIGNER, true);
        assert!(!matches!(e, Error::PolicyLooseningUnproven), "{e:?}");
        // Without the downgrade event, or with one for a key that wasn't the last one's: refused.
        let e = run(&SIGNER, false);
        assert!(matches!(e, Error::PolicyLooseningUnproven), "{e:?}");
        let e = run(&[1, 2, 3], true);
        assert!(matches!(e, Error::PolicyLooseningUnproven), "{e:?}");
    }

    /// D101 (review L2): row 70a's list holds at most 16 ids; a longer one is refused, and the
    /// backfill then proves nothing (each removal alerts).
    #[test]
    fn more_than_sixteen_event_ids_are_refused() {
        let list = |n: u8| {
            fake(move |path| {
                if path.starts_with("/v1/account/events?") {
                    let ids: Vec<String> = (0..n).map(|i| encode_b64url(&[i; 16])).collect();
                    return (200, json!({ "event_ids": ids }));
                }
                nothing(path)
            })
        };
        let f = list(16);
        let mut c = setup(&f, true);
        assert_eq!(
            block(c.account_events_for(KEY_REMOVE_EVENT, &GONE))
                .unwrap()
                .len(),
            16
        );
        let f = list(17);
        let mut c = setup(&f, true);
        let e = block(c.account_events_for(KEY_REMOVE_EVENT, &GONE)).unwrap_err();
        assert!(matches!(e, Error::Protocol(_)), "{e:?}");
        let store = MemoryTrustedKeyStore::default();
        assert!(block(c.find_removal_evidence(&store, &[GONE.to_vec()])).is_empty());
    }

    /// D101 (review M2): a device that skipped the record before the keyless switch takes the
    /// switch only while the server lists no key; otherwise it stays keyed and alerts. Without a
    /// gap the proofs decide as before.
    #[test]
    fn a_keyless_switch_over_a_gap_needs_an_empty_server_key_list() {
        use crate::policy::{LoosenedField, SecurityMode};
        let mut prev = keyed(None);
        prev.security_mode = Some(SecurityMode::Keyed);
        prev.revision = Some(1);
        let remembered = RememberedPolicy {
            revision: 1,
            hash: prev.record_hash(),
            values: prev.clone(),
        };
        let mut fields = keyed(Some(5));
        fields.security_mode = Some(SecurityMode::Keyless);
        fields
            .security_keys
            .get_mut(SIGNER.as_slice())
            .unwrap()
            .removed_evidence = Some(EV);
        // The downgrade proven by the key's own entry (D97 review F4).
        let proofs = |server_lists_no_key| crate::client::trusted_keys::RemovalProofs {
            keys: [SIGNER.to_vec()].into(),
            downgraded: Some(SIGNER.to_vec()),
            server_lists_no_key,
        };
        let vet = |next: &AccountPolicy, empty: bool| {
            crate::client::account_policy::vet_record(Some(&remembered), next, None, &proofs(empty))
        };
        // Revision 2: no gap.
        let next = AccountPolicy::successor(Some(&prev), &fields);
        assert!(!next.switches_keyless_over_a_gap(&remembered));
        let u = vet(&next, false);
        assert!(!u.alert, "{u:?}");
        assert_eq!(
            u.accepted.unwrap().security_mode,
            Some(SecurityMode::Keyless)
        );
        // Revision 3: this device skipped revision 2.
        let mut next = next;
        next.revision = Some(3);
        next.prev_hash = Some([0x77; 32]);
        assert!(next.switches_keyless_over_a_gap(&remembered));
        let u = vet(&next, false);
        assert!(u.alert);
        assert_eq!(u.rejected, [LoosenedField::SecurityMode]);
        assert_eq!(u.accepted.unwrap().security_mode, Some(SecurityMode::Keyed));
        let r = u.remember.unwrap();
        assert_eq!(r.revision, 3);
        assert_eq!(r.values.security_mode, Some(SecurityMode::Keyed));
        // The key's removal itself stands (it only takes trust away).
        assert!(
            r.values.security_keys[SIGNER.as_slice()]
                .removed_at_ms
                .is_some()
        );
        let u = vet(&next, true);
        assert!(!u.alert, "{u:?}");
        assert_eq!(
            u.accepted.unwrap().security_mode,
            Some(SecurityMode::Keyless)
        );
    }
}
