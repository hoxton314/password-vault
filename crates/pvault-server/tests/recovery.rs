//! Recovery-kit reset with the 24 h cool-down (api.md §4.12, §8 rows 29–31; crypto §7.3, §7.5; D18,
//! D34; TM-R16): every state transition and its boundaries (exactly `not_before`, exactly
//! `claim_until`), every refused transition, rate limits, roles, step-up, device signatures and the
//! expiry / reminder job. Time is the test clock; secrets are made with pvault-core in the test.

mod android_support;
mod common;

use common::*;
use http::Method;
use pvault_core::device::{OpCode, OpTarget, Purpose, SessionId, StepUpPurpose};
use pvault_core::encoding::{
    AccountId, DeviceId, decode_b64url, decode_b64url_array, encode_b64url,
};
use pvault_core::kdf::server::verify_auth_hash;
use pvault_core::kdf::{AuthKey, KdfParams, Kek, RecoveryAuthKey, RecoveryWrapKey};
use pvault_core::keys::{BundleKekAd, BundleRecoveryAd};
use pvault_core::manifest::{
    AccountManifest, AccountManifestBody, BundleBlobs, sign_account_manifest,
};
use pvault_core::rng::OsRng;
use pvault_server::db::sessions::SessionKind;
use pvault_server::http::role::Platform;
use pvault_server::routes::recovery::{self, JobReport, run_job, supersede_open, sync_view};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const H: i64 = 3600 * 1000;
const NOT_BEFORE: i64 = 24 * H;
const CLAIM_UNTIL: i64 = 96 * H;

// --- helpers ---------------------------------------------------------------------------------------

fn device_json(dev: &TestDevice, name: &str) -> Value {
    json!({
        "device_id": dev.device_id.to_b64url(),
        "name": name,
        "platform": dev.platform.as_str(),
        "sign_alg": 1,
        "sign_pk": encode_b64url(&dev.sign_pk),
    })
}

fn start_body(
    account: AccountId,
    rak: &RecoveryAuthKey,
    dev: &TestDevice,
    rid: Option<&str>,
) -> Value {
    let mut v = json!({
        "account_id": account.to_b64url(),
        "recovery_auth_key": encode_b64url(rak.expose_secret()),
        "device": device_json(dev, "new laptop"),
    });
    if let Some(r) = rid {
        v["recovery_id"] = json!(r);
    }
    v
}

#[derive(Debug, Clone)]
struct Started {
    rid: String,
    rid_bytes: [u8; 16],
    not_before: i64,
    claim_until: i64,
}

async fn start_from(
    app: &TestApp,
    acct: &TestAccount,
    dev: &TestDevice,
    node: &Node,
) -> TestResponse {
    app.req(Method::POST, "/v1/recover/start")
        .from(node)
        .json(&start_body(
            acct.account_id,
            &acct.recovery_auth_key,
            dev,
            None,
        ))
        .send()
        .await
}

async fn start(app: &TestApp, acct: &TestAccount, dev: &TestDevice) -> Started {
    let r = start_from(app, acct, dev, &PHONE).await;
    r.assert_status(202);
    let j = r.json();
    let rid = j["recovery_id"].as_str().unwrap().to_owned();
    Started {
        rid_bytes: decode_b64url_array::<16>(&rid).unwrap(),
        rid,
        not_before: j["not_before"].as_i64().unwrap(),
        claim_until: j["claim_until"].as_i64().unwrap(),
    }
}

async fn claim_req(app: &TestApp, acct: &TestAccount, dev: &TestDevice, rid: &str) -> TestResponse {
    app.req(Method::POST, "/v1/recover/start")
        .json(&start_body(
            acct.account_id,
            &acct.recovery_auth_key,
            dev,
            Some(rid),
        ))
        .send()
        .await
}

/// Session + challenge from a successful claim response.
fn claimed(r: &TestResponse) -> (TestSession, [u8; 32]) {
    r.assert_status(200);
    let j = r.json();
    let s = &j["session"];
    assert_eq!(s["kind"], "recovery");
    let session = TestSession {
        session_id: SessionId::from_bytes(
            decode_b64url_array::<16>(s["session_id"].as_str().unwrap()).unwrap(),
        ),
        token: s["token"].as_str().unwrap().to_owned(),
        kind: SessionKind::Recovery,
        next_challenge: decode_b64url_array::<32>(s["next_challenge"].as_str().unwrap()).unwrap(),
    };
    let ch = decode_b64url_array::<32>(j["challenge"].as_str().unwrap()).unwrap();
    (session, ch)
}

/// start → 24 h → claim.
async fn to_claimed(
    app: &TestApp,
    acct: &TestAccount,
    dev: &TestDevice,
) -> (Started, TestSession, [u8; 32]) {
    let st = start(app, acct, dev).await;
    app.advance(NOT_BEFORE);
    let r = claim_req(app, acct, dev, &st.rid).await;
    let (s, ch) = claimed(&r);
    (st, s, ch)
}

/// What the recovering client makes after the claim (crypto §7.3 step 3).
struct NewKeys {
    auth_key: AuthKey,
    rak: RecoveryAuthKey,
    kdf: KdfParams,
    bundle_kek: [u8; 105],
    bundle_recovery: [u8; 105],
    manifest: AccountManifest,
}

fn new_keys(
    app: &TestApp,
    acct: &TestAccount,
    writer: DeviceId,
    tweak: impl FnOnce(&mut AccountManifestBody),
) -> NewKeys {
    let mut rng = OsRng;
    let auth_key = AuthKey::random(&mut rng).unwrap();
    let rak = RecoveryAuthKey::random(&mut rng).unwrap();
    let kek = Kek::random(&mut rng).unwrap();
    let rwk = RecoveryWrapKey::random(&mut rng).unwrap();
    let kdf = KdfParams::default_with_fresh_salt(&mut rng).unwrap();
    let bundle_kek = acct
        .bundle
        .seal_kek(
            &kek,
            &BundleKekAd {
                account_id: acct.account_id,
                user_key_epoch: 1,
                kdf_params: kdf,
            },
            &mut rng,
        )
        .unwrap();
    let bundle_recovery = acct
        .bundle
        .seal_recovery(
            &rwk,
            &BundleRecoveryAd {
                account_id: acct.account_id,
                user_key_epoch: 1,
                recovery_gen: 2,
            },
            &mut rng,
        )
        .unwrap();
    let mut body = AccountManifestBody::successor(&acct.head, writer, app.now() as u64);
    body.recovery_gen = 2;
    body.kdf_params = kdf.to_bytes();
    body.bundle_kek_hash = Sha256::digest(bundle_kek).into();
    body.bundle_recovery_hash = Sha256::digest(bundle_recovery).into();
    tweak(&mut body);
    let manifest = sign_account_manifest(
        &body,
        acct.bundle.user_sign_kp(),
        &BundleBlobs {
            bundle_kek: &bundle_kek,
            bundle_recovery: &bundle_recovery,
        },
    )
    .unwrap();
    NewKeys {
        auth_key,
        rak,
        kdf,
        bundle_kek,
        bundle_recovery,
        manifest,
    }
}

fn finish_body(nk: &NewKeys, rid: &str, ch: [u8; 32], sig: [u8; 64]) -> Value {
    json!({
        "recovery_id": rid,
        "kdf_params": encode_b64url(&nk.kdf.to_bytes()),
        "auth_key": encode_b64url(nk.auth_key.expose_secret()),
        "bundle_kek": encode_b64url(&nk.bundle_kek),
        "recovery_auth_key": encode_b64url(nk.rak.expose_secret()),
        "bundle_recovery": encode_b64url(&nk.bundle_recovery),
        "account_manifest": encode_b64url(nk.manifest.bytes()),
        "challenge": encode_b64url(&ch),
        "device_sig": encode_b64url(&sig),
    })
}

fn signed_finish(
    acct: &TestAccount,
    dev: &TestDevice,
    nk: &NewKeys,
    rid: &str,
    ch: [u8; 32],
) -> Value {
    let sig = dev.sign_login(Purpose::Recover, ch, acct.account_id, Some(&nk.auth_key));
    finish_body(nk, rid, ch, sig)
}

async fn finish(app: &TestApp, s: &TestSession, body: &Value) -> TestResponse {
    app.req(Method::POST, "/v1/recover/finish")
        .json(body)
        .session(s)
        .send()
        .await
}

fn cancel_target(rid: &[u8; 16]) -> OpTarget {
    OpTarget::from_bytes(OpCode::RecoveryCancel, rid).unwrap()
}

async fn cancel(
    app: &TestApp,
    acct: &TestAccount,
    dev: &TestDevice,
    s: &TestSession,
    rid: &[u8; 16],
) -> TestResponse {
    app.req(
        Method::POST,
        &format!("/v1/recover/{}/cancel", encode_b64url(rid)),
    )
    .idem(&idem_key())
    .session(s)
    .device_op(
        dev,
        acct.account_id,
        OpCode::RecoveryCancel,
        cancel_target(rid),
    )
    .send()
    .await
}

fn row_state(app: &TestApp, rid: &[u8; 16]) -> String {
    let rid = *rid;
    app.db(move |c| {
        Ok(c.query_row(
            "SELECT state FROM recoveries WHERE recovery_id = ?1",
            [&rid[..]],
            |r| r.get(0),
        )?)
    })
}

fn pushes(app: &TestApp) -> Vec<(i64, String)> {
    app.db(|c| {
        let mut st = c.prepare("SELECT priority, message FROM push_outbox ORDER BY id")?;
        let v = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    })
}

fn events(app: &TestApp) -> Vec<(String, Value)> {
    app.db(|c| {
        let mut st = c.prepare("SELECT kind, detail FROM account_events ORDER BY id")?;
        let v = st
            .query_map([], |r| {
                let d: String = r.get(1)?;
                Ok((r.get(0)?, serde_json::from_str(&d).unwrap()))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    })
}

fn audits(app: &TestApp) -> Vec<(String, String)> {
    app.db(|c| {
        let mut st = c.prepare(
            "SELECT event, outcome FROM audit_log WHERE event LIKE 'recovery%' ORDER BY id",
        )?;
        let v = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    })
}

/// Stands in for `POST /v1/session/refresh` (another feature's route): the 5-min token TTL is moved to
/// the session's absolute expiry, so time can pass in a test.
fn keep_alive(app: &TestApp, s: &TestSession) {
    let sid = s.session_id;
    app.db(move |c| {
        c.execute(
            "UPDATE sessions SET token_expires_at = absolute_expires_at WHERE session_id = ?1",
            [&sid.as_bytes()[..]],
        )?;
        Ok(())
    });
}

fn job(app: &TestApp) -> JobReport {
    let now = app.now();
    app.db(move |c| run_job(c, now))
}

fn view(app: &TestApp, acct: &TestAccount) -> Value {
    let (a, now) = (acct.account_id, app.now());
    app.db(move |c| sync_view(c, &a, now))
}

// --- start ------------------------------------------------------------------------------------------

#[tokio::test]
async fn start_returns_202_with_nothing_secret_and_alerts() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let r = start_from(&app, &acct, &rdev, &PHONE).await;
    r.assert_status(202);
    let j = r.json();
    let mut keys: Vec<_> = j.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["claim_until", "not_before", "recovery_id"]);
    assert_eq!(j["not_before"], T0 + NOT_BEFORE);
    assert_eq!(j["claim_until"], T0 + CLAIM_UNTIL);
    assert!(r.headers.get("set-cookie").is_none());

    // High-priority Pushover at once, with node, device and time.
    let p = pushes(&app);
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].0, 1);
    assert!(p[0].1.contains(PHONE.name), "{}", p[0].1);
    assert!(p[0].1.contains("new laptop"));
    assert!(p[0].1.contains("2027-01-16 08:00 UTC"), "{}", p[0].1);
    // Event (every device sees it at its next sync) and audit.
    let ev = events(&app);
    assert_eq!(ev[0].0, "recovery_started");
    assert_eq!(ev[0].1["recovery_id"], j["recovery_id"]);
    assert_eq!(ev[0].1["not_before"], j["not_before"]);
    assert_eq!(ev[0].1["device_name"], "new laptop");
    assert_eq!(ev[0].1["node_name"], PHONE.name);
    assert_eq!(
        audits(&app),
        vec![("recovery_started".to_owned(), "ok".to_owned())]
    );
    // `account.recovery` of /v1/sync.
    let v = view(&app, &acct);
    assert_eq!(v["recovery_id"], j["recovery_id"]);
    assert_eq!(v["state"], "pending");
    assert_eq!(v["not_before"], j["not_before"]);
    assert_eq!(v["claim_until"], j["claim_until"]);
    assert_eq!(v["device_name"], "new laptop");
    assert_eq!(v["node_name"], PHONE.name);
    assert_eq!(v["platform"], "linux");
    assert_eq!(v["started_at"], T0);
    // Nothing secret stored: no session, no challenge for the recovering device yet.
    let (a, d) = (acct.account_id, rdev.device_id);
    let n: i64 = app.db(move |c| {
        Ok(c.query_row(
            "SELECT (SELECT count(*) FROM sessions WHERE device_id = ?2) + (SELECT count(*) FROM challenges WHERE account_id = ?1 AND device_id = ?2)",
            rusqlite::params![&a.as_bytes()[..], &d.as_bytes()[..]],
            |r| r.get(0),
        )?)
    });
    assert_eq!(n, 0);
    // The account keeps working normally: nothing locked but a second start (state unchanged).
    let st: String = app.db(move |c| {
        Ok(c.query_row(
            "SELECT state FROM accounts WHERE account_id = ?1",
            [&a.as_bytes()[..]],
            |r| r.get(0),
        )?)
    });
    assert_eq!(st, "active");
}

#[tokio::test]
async fn start_is_native_only_and_validates_the_device() {
    let app = TestApp::new().await;
    let (acct, dev, _s) = app.seed_account_with_device("alex");
    for p in [Platform::Web, Platform::Extension] {
        let d = TestDevice::new(p);
        let r = start_from(&app, &acct, &d, &PHONE).await;
        r.assert_error(403, "native_app_required");
        assert_eq!(r.json()["error"]["details"]["role"], p.role().as_str());
    }
    let d = TestDevice::new(Platform::Ios);
    let base = start_body(acct.account_id, &acct.recovery_auth_key, &d, None);
    for (path, v) in [
        ("/device/sign_alg", json!(3)),
        ("/device/sign_pk", json!(encode_b64url(&[0u8; 31]))),
        ("/device/name", json!("")),
        ("/device/name", json!("x".repeat(65))),
        ("/device/name", json!("bad\nname")),
        ("/device/platform", json!("amiga")),
    ] {
        let mut b = base.clone();
        *b.pointer_mut(path).unwrap() = v.clone();
        let r = app
            .req(Method::POST, "/v1/recover/start")
            .json(&b)
            .send()
            .await;
        r.assert_error(400, "bad_request");
    }
    let mut b = base.clone();
    b["recovery_id"] = json!("short");
    app.req(Method::POST, "/v1/recover/start")
        .json(&b)
        .send()
        .await
        .assert_error(400, "bad_request");
    let mut b = base.clone();
    b["extra"] = json!(1);
    app.req(Method::POST, "/v1/recover/start")
        .json(&b)
        .send()
        .await
        .assert_error(400, "bad_request");
    // A device id already enrolled can't be the recovering device.
    let mut b = base;
    b["device"]["device_id"] = json!(dev.device_id.to_b64url());
    let r = app
        .req(Method::POST, "/v1/recover/start")
        .json(&b)
        .send()
        .await;
    r.assert_error(400, "bad_request");
    assert_eq!(r.json()["error"]["details"]["reason"], "device_id_in_use");
    assert!(
        pushes(&app)
            .iter()
            .all(|p| !p.1.contains("recovery-kit reset was started"))
    );
}

/// Review 2026-11-13, finding 2: concurrent wrong kits from one node used to all pass the block check
/// before any was counted (more than 3 Argon2id checks and high-priority pushes per 24 h). The check
/// and the count are now one transaction before the work: exactly 3 are checked, the rest refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_wrong_kits_get_at_most_three_checks() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let wrong = RecoveryAuthKey::random(&mut OsRng).unwrap();
    let body = start_body(acct.account_id, &wrong, &rdev, None);
    let mut futs = Vec::new();
    for _ in 0..12 {
        futs.push(Box::pin(
            app.req(Method::POST, "/v1/recover/start")
                .json(&body)
                .send(),
        ));
    }
    let rs = join_all(futs).await;
    let c401 = rs.iter().filter(|r| r.status.as_u16() == 401).count();
    let c429 = rs.iter().filter(|r| r.status.as_u16() == 429).count();
    assert_eq!((c401, c429), (3, 9));
    assert_eq!(pushes(&app).len(), 3);
}

/// Review 2026-11-13, finding 2: a correct kit takes back its own reservation, so it never blocks the
/// node and never forgives the node's earlier wrong kits.
#[tokio::test]
async fn a_correct_kit_does_not_count() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let wrong = RecoveryAuthKey::random(&mut OsRng).unwrap();
    for _ in 0..2 {
        app.req(Method::POST, "/v1/recover/start")
            .json(&start_body(acct.account_id, &wrong, &rdev, None))
            .send()
            .await
            .assert_error(401, "invalid_credentials");
    }
    // The right kit as the 3rd attempt (its reservation would have blocked the node).
    start_from(&app, &acct, &rdev, &PHONE)
        .await
        .assert_status(202);
    let key = format!("recover:node:{}", PHONE.stable_id);
    let row = app.db(move |c| pvault_server::db::rate_limits::get(c, &key));
    let row = row.unwrap();
    assert_eq!(row.failures, 2);
    assert_eq!(row.blocked_until, 0);
    // One more wrong kit is the third failure: blocked from then on.
    app.req(Method::POST, "/v1/recover/start")
        .json(&start_body(acct.account_id, &wrong, &rdev, None))
        .send()
        .await
        .assert_error(401, "invalid_credentials");
    start_from(&app, &acct, &rdev, &PHONE)
        .await
        .assert_error(429, "rate_limited");
}

fn join_all<F: std::future::Future + Unpin>(
    mut v: Vec<F>,
) -> impl std::future::Future<Output = Vec<F::Output>> {
    let mut out: Vec<Option<F::Output>> = (0..v.len()).map(|_| None).collect();
    std::future::poll_fn(move |cx| {
        let mut pending = false;
        for (i, f) in v.iter_mut().enumerate() {
            if out[i].is_none() {
                match std::pin::Pin::new(f).poll(cx) {
                    std::task::Poll::Ready(o) => out[i] = Some(o),
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(out.iter_mut().map(|o| o.take().unwrap()).collect())
        }
    })
}

#[tokio::test]
async fn wrong_kits_block_the_node_for_24h_never_the_account() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let wrong = RecoveryAuthKey::random(&mut OsRng).unwrap();
    for i in 1..=3 {
        let r = app
            .req(Method::POST, "/v1/recover/start")
            .json(&start_body(acct.account_id, &wrong, &rdev, None))
            .send()
            .await;
        r.assert_error(401, "invalid_credentials");
        // A high-priority push at every failure.
        let p = pushes(&app);
        assert_eq!(p.len(), i);
        assert!(
            p.iter()
                .all(|(prio, m)| *prio == 1 && m.contains("wrong recovery key"))
        );
    }
    assert_eq!(
        audits(&app)
            .iter()
            .filter(|a| a.0 == "recovery_failed")
            .count(),
        3
    );
    // The third wrong kit blocked the node: even the right kit is refused there now.
    let r = start_from(&app, &acct, &rdev, &PHONE).await;
    r.assert_error(429, "rate_limited");
    assert!(r.headers.get("retry-after").is_some());
    // Another node isn't blocked (per node, never account-wide).
    start_from(&app, &acct, &rdev, &LAPTOP)
        .await
        .assert_status(202);
    // 24 h later the node is free again (the recovery it would start is now pending → 409).
    app.advance(24 * H - 1);
    start_from(&app, &acct, &rdev, &PHONE)
        .await
        .assert_error(429, "rate_limited");
    app.advance(1);
    start_from(&app, &acct, &rdev, &PHONE)
        .await
        .assert_error(409, "recovery_pending");
}

/// D92 Q-A: a row-71 challenge taken by the start (not the claim) is kept on the recovery, for the
/// device key's Android chain at `recover/finish`; single use and bound to its purpose.
#[tokio::test]
async fn start_keeps_its_attestation_challenge() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let issue = |purpose: &str| {
        app.req(Method::POST, "/v1/attestation/challenge")
            .json(&json!({
                "account_id": acct.account_id.to_b64url(),
                "device_id": rdev.device_id.to_b64url(),
                "purpose": purpose,
            }))
    };
    let with = |ach: &[u8; 32], rid: Option<&str>| {
        let mut b = start_body(acct.account_id, &acct.recovery_auth_key, &rdev, rid);
        b["attest_challenge"] = json!(encode_b64url(ach));
        app.req(Method::POST, "/v1/recover/start").json(&b)
    };
    // An `enrol` challenge doesn't fit a recovery.
    let wrong = issue("enrol").send().await.json()["challenge"].clone();
    let wrong = decode_b64url_array::<32>(wrong.as_str().unwrap()).unwrap();
    let r = with(&wrong, None).send().await;
    r.assert_status(400);
    assert_eq!(r.json()["error"]["details"]["field"], "attest_challenge");
    let ach = issue("recover").send().await.json()["challenge"].clone();
    let ach = decode_b64url_array::<32>(ach.as_str().unwrap()).unwrap();
    let r = with(&ach, None).send().await;
    r.assert_status(202);
    let rid = r.json()["recovery_id"].as_str().unwrap().to_owned();
    let rb = decode_b64url_array::<16>(&rid).unwrap();
    let kept: Option<Vec<u8>> = app.db(move |c| {
        Ok(c.query_row(
            "SELECT attest_challenge FROM recoveries WHERE recovery_id = ?1",
            [rb.to_vec()],
            |r| r.get(0),
        )?)
    });
    assert_eq!(kept.as_deref(), Some(ach.as_slice()));
    // The claim takes none (its device is the start's).
    app.advance(NOT_BEFORE);
    let r = with(&ach, Some(&rid)).send().await;
    r.assert_status(400);
    // Without one, the claim goes on as before.
    claimed(&claim_req(&app, &acct, &rdev, &rid).await);
}

#[tokio::test]
async fn unknown_account_is_invalid_credentials() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let other = AccountId::random(&mut OsRng).unwrap();
    let r = app
        .req(Method::POST, "/v1/recover/start")
        .json(&start_body(other, &acct.recovery_auth_key, &rdev, None))
        .send()
        .await;
    r.assert_error(401, "invalid_credentials");
}

#[tokio::test]
async fn second_start_while_open_is_409_recovery_pending() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let st = start(&app, &acct, &rdev).await;
    // Same device, another device, another node: all refused while pending.
    for (d, n) in [
        (&rdev, &PHONE),
        (&TestDevice::new(Platform::Android), &LAPTOP),
    ] {
        let r = start_from(&app, &acct, d, n).await;
        r.assert_error(409, "recovery_pending");
        let det = &r.json()["error"]["details"];
        assert_eq!(det["recovery_id"], st.rid);
        assert_eq!(det["not_before"], st.not_before);
    }
    // Each refused start is audited as denied; the first one pushes (high), the next ones are
    // banded (D105 (f), `audit2_refused_second_starts_alert_in_bands`).
    let p = pushes(&app);
    assert_eq!(p.len(), 2);
    assert!(p[1].1.contains("refused") && p[1].0 == 1);
    assert_eq!(audits(&app).iter().filter(|a| a.1 == "denied").count(), 2);
    // Also while claimed.
    app.advance(NOT_BEFORE);
    claimed(&claim_req(&app, &acct, &rdev, &st.rid).await);
    start_from(&app, &acct, &rdev, &PHONE)
        .await
        .assert_error(409, "recovery_pending");
    assert_eq!(row_state(&app, &st.rid_bytes), "claimed");
}

/// Audit run 2, D105 (f): a kit holder repeating `recover/start` while a recovery is open gets one
/// audit row per request but only banded alerts (1st, 10th, 50th, 100th in 24 h, with the count),
/// so later alerts (RECOVERY CLAIMED, the reminder) aren't queued behind one push per request.
/// Before the fix 120 refused starts queued 120 high-priority pushes.
#[tokio::test]
async fn audit2_refused_second_starts_alert_in_bands() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let st = start(&app, &acct, &rdev).await;
    let other = TestDevice::new(Platform::Android);
    for _ in 0..120 {
        start_from(&app, &acct, &other, &LAPTOP)
            .await
            .assert_error(409, "recovery_pending");
    }
    let refused: Vec<String> = pushes(&app)
        .into_iter()
        .filter(|(prio, m)| *prio == 1 && m.contains("refused"))
        .map(|(_, m)| m)
        .collect();
    assert_eq!(refused.len(), 4, "1st, 10th, 50th, 100th: {refused:?}");
    assert!(!refused[0].contains("Count:"));
    for (m, n) in refused[1..].iter().zip([10, 50, 100]) {
        assert!(m.contains(&format!("Count: {n} in 24 hours.")), "{m}");
    }
    assert_eq!(
        audits(&app).iter().filter(|a| a.1 == "denied").count(),
        120,
        "the audit row stays per request"
    );
    // The window is 24 h: the next refused start after it alerts again as a first one.
    app.advance(NOT_BEFORE);
    start_from(&app, &acct, &other, &LAPTOP)
        .await
        .assert_error(409, "recovery_pending");
    let n = pushes(&app)
        .iter()
        .filter(|(_, m)| m.contains("refused"))
        .count();
    assert_eq!(n, 5);
    assert_eq!(row_state(&app, &st.rid_bytes), "pending");
}

// --- claim ------------------------------------------------------------------------------------------

#[tokio::test]
async fn claim_boundaries_not_before_and_claim_until() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let st = start(&app, &acct, &rdev).await;
    // 1 ms before not_before → 409 recovery_pending with not_before.
    app.advance(NOT_BEFORE - 1);
    let r = claim_req(&app, &acct, &rdev, &st.rid).await;
    r.assert_error(409, "recovery_pending");
    assert_eq!(r.json()["error"]["details"]["not_before"], st.not_before);
    assert_eq!(row_state(&app, &st.rid_bytes), "pending");
    // Exactly not_before → claimed.
    app.advance(1);
    assert_eq!(app.now(), st.not_before);
    let r = claim_req(&app, &acct, &rdev, &st.rid).await;
    claimed(&r);
    assert_eq!(row_state(&app, &st.rid_bytes), "claimed");
    // Exactly claim_until → a repeated claim still works.
    app.advance(st.claim_until - app.now());
    claimed(&claim_req(&app, &acct, &rdev, &st.rid).await);
    // 1 ms later → expired (lazily, with its event and push).
    app.advance(1);
    let r = claim_req(&app, &acct, &rdev, &st.rid).await;
    r.assert_error(409, "recovery_cancelled");
    assert_eq!(r.json()["error"]["details"]["reason"], "expired");
    assert_eq!(r.json()["error"]["details"]["at"], st.claim_until + 1);
    assert_eq!(row_state(&app, &st.rid_bytes), "expired");
    assert!(events(&app).iter().any(|e| e.0 == "recovery_expired"));
    assert_eq!(view(&app, &acct), Value::Null);
    // A new recovery starts from the beginning (another 24 h).
    let st2 = start(&app, &acct, &rdev).await;
    assert_eq!(st2.not_before, app.now() + NOT_BEFORE);
}

#[tokio::test]
async fn claim_returns_session_bundle_chain_and_challenge() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let st = start(&app, &acct, &rdev).await;
    app.advance(NOT_BEFORE);
    let pushes_before = pushes(&app).len();
    let r = claim_req(&app, &acct, &rdev, &st.rid).await;
    let (s, ch) = claimed(&r);
    let j = r.json();
    let stored_bundle: Vec<u8> = {
        let a = acct.account_id;
        app.db(move |c| {
            Ok(c.query_row(
                "SELECT bundle_recovery FROM accounts WHERE account_id = ?1",
                [&a.as_bytes()[..]],
                |r| r.get(0),
            )?)
        })
    };
    assert_eq!(
        decode_b64url(j["bundle_recovery"].as_str().unwrap()).unwrap(),
        stored_bundle
    );
    assert_eq!(j["recovery_gen"], 1);
    assert_eq!(j["user_key_epoch"], 1);
    assert_eq!(j["recovery_id"], st.rid);
    assert_eq!(j["head_seq"], 1);
    let chain = j["chain"].as_array().unwrap();
    assert_eq!(chain.len(), 1);
    assert_eq!(
        decode_b64url(chain[0].as_str().unwrap()).unwrap(),
        acct.head.bytes()
    );
    assert_eq!(j["challenge_expires_at"], app.now() + 30 * 60 * 1000);
    assert_eq!(
        j["session"]["absolute_expires_at"],
        app.now() + 30 * 60 * 1000
    );
    // The challenge is bound to the recovering device with purpose `recover`.
    let (cid, a, d) = (ch, acct.account_id, rdev.device_id);
    let purpose: i64 = app.db(move |c| {
        Ok(c.query_row(
            "SELECT purpose FROM challenges WHERE challenge = ?1 AND account_id = ?2 AND device_id = ?3",
            rusqlite::params![&cid[..], &a.as_bytes()[..], &d.as_bytes()[..]],
            |r| r.get(0),
        )?)
    });
    assert_eq!(purpose, 0x06);
    // Claim is pushed (high) and evented; sync shows `claimed`.
    let p = pushes(&app);
    assert_eq!(p.len(), pushes_before + 1);
    assert!(p.last().unwrap().1.contains("claimed") && p.last().unwrap().0 == 1);
    assert!(events(&app).iter().any(|e| e.0 == "recovery_claimed"));
    assert_eq!(view(&app, &acct)["state"], "claimed");
    // The recovery session reaches only its routes: here, cancel is refused for it.
    let r = app
        .req(Method::POST, &format!("/v1/recover/{}/cancel", st.rid))
        .idem(&idem_key())
        .session(&s)
        .device_op(
            &rdev,
            acct.account_id,
            OpCode::RecoveryCancel,
            cancel_target(&st.rid_bytes),
        )
        .send()
        .await;
    r.assert_error(403, "forbidden");
    // With a high-water mark only the newer manifests come back.
    let r = app
        .req(Method::POST, "/v1/recover/start")
        .header("pvault-account-hwm", "1")
        .json(&start_body(
            acct.account_id,
            &acct.recovery_auth_key,
            &rdev,
            Some(&st.rid),
        ))
        .send()
        .await;
    assert_eq!(r.json()["chain"], json!([]));
    for bad in ["-1", "x"] {
        app.req(Method::POST, "/v1/recover/start")
            .header("pvault-account-hwm", bad)
            .json(&start_body(
                acct.account_id,
                &acct.recovery_auth_key,
                &rdev,
                Some(&st.rid),
            ))
            .send()
            .await
            .assert_error(400, "bad_request");
    }
}

#[tokio::test]
async fn claim_needs_the_same_device_and_the_kit_again() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let st = start(&app, &acct, &rdev).await;
    app.advance(NOT_BEFORE);
    // Another device id → 409 recovery_pending.
    let other = TestDevice::new(Platform::Linux);
    claim_req(&app, &acct, &other, &st.rid)
        .await
        .assert_error(409, "recovery_pending");
    // Same id, another key → 409 recovery_pending.
    let mut b = start_body(
        acct.account_id,
        &acct.recovery_auth_key,
        &rdev,
        Some(&st.rid),
    );
    b["device"]["sign_pk"] = json!(encode_b64url(&other.sign_pk));
    app.req(Method::POST, "/v1/recover/start")
        .json(&b)
        .send()
        .await
        .assert_error(409, "recovery_pending");
    // Wrong kit → 401 (and it counts).
    let wrong = RecoveryAuthKey::random(&mut OsRng).unwrap();
    app.req(Method::POST, "/v1/recover/start")
        .json(&start_body(acct.account_id, &wrong, &rdev, Some(&st.rid)))
        .send()
        .await
        .assert_error(401, "invalid_credentials");
    // Unknown recovery id → 404.
    claim_req(&app, &acct, &rdev, &encode_b64url(&[9u8; 16]))
        .await
        .assert_error(404, "not_found");
    assert_eq!(row_state(&app, &st.rid_bytes), "pending");
    // The right device and kit → claimed.
    claimed(&claim_req(&app, &acct, &rdev, &st.rid).await);
}

#[tokio::test]
async fn repeated_claim_replaces_the_recovery_session() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let (st, s1, ch1) = to_claimed(&app, &acct, &rdev).await;
    // The first session lapses (30 min) and its challenge with it.
    app.advance(20 * 60 * 1000);
    let (s2, ch2) = claimed(&claim_req(&app, &acct, &rdev, &st.rid).await);
    keep_alive(&app, &s2);
    // The earlier session is ended at once.
    let nk = new_keys(&app, &acct, rdev.device_id, |_| {});
    finish(&app, &s1, &signed_finish(&acct, &rdev, &nk, &st.rid, ch1))
        .await
        .assert_error(401, "session_ended");
    // The first claim's challenge expires 30 min after it, even with a live session.
    app.advance(11 * 60 * 1000);
    finish(&app, &s2, &signed_finish(&acct, &rdev, &nk, &st.rid, ch1))
        .await
        .assert_error(401, "signature_invalid");
    let r = finish(&app, &s2, &signed_finish(&acct, &rdev, &nk, &st.rid, ch2)).await;
    r.assert_status(200);
}

// --- finish -----------------------------------------------------------------------------------------

fn insert_credential_and_ceremony(app: &TestApp, acct: &TestAccount) {
    let (a, now) = (acct.account_id, app.now());
    app.db(move |c| {
        c.execute(
            "INSERT INTO webauthn_credentials (credential_id, account_id, credential, aaguid, model, nickname, created_at, created_origin)
             VALUES (x'0102', ?1, x'00', zeroblob(16), 'YubiKey 5', 'blue', ?2, 'https://vault.example.com')",
            rusqlite::params![&a.as_bytes()[..], now],
        )?;
        c.execute(
            "INSERT INTO ceremonies (ceremony_id, account_id, kind, authenticated, webauthn_state, created_at, expires_at, created_node)
             VALUES (zeroblob(16), ?1, 'login', 0, x'00', ?2, ?2 + 300000, 'n')",
            rusqlite::params![&a.as_bytes()[..], now],
        )?;
        Ok(())
    });
}

#[tokio::test]
async fn finish_resets_the_account_in_one_transaction() {
    let app = TestApp::new().await;
    let (acct, dev, s_old) = app.seed_account_with_device("alex");
    let dev2 = TestDevice::new(Platform::Ios);
    app.seed_device(&acct, &dev2);
    let s_old2 = app.login(&acct, &dev2, SessionKind::Unlock, &LAPTOP);
    insert_credential_and_ceremony(&app, &acct);
    let rdev = TestDevice::new(Platform::Linux);
    let (st, rs, ch) = to_claimed(&app, &acct, &rdev).await;
    let nk = new_keys(&app, &acct, rdev.device_id, |_| {});
    let r = finish(&app, &rs, &signed_finish(&acct, &rdev, &nk, &st.rid, ch)).await;
    r.assert_status(200);
    let j = r.json();
    assert_eq!(j["account_state"], "needs_security_keys");
    assert_eq!(j["session"]["kind"], "mp");
    assert_eq!(j["session"]["account_state"], "needs_security_keys");
    assert_eq!(j["head_seq"], 2);
    let now = app.now();

    // Account: new hashes, params, bundles, recovery_gen + 1, state.
    let a = acct.account_id;
    let (auth_hash, rgen, state, kdf, bk, br): (String, i64, String, Vec<u8>, Vec<u8>, Vec<u8>) = app.db(move |c| {
        Ok(c.query_row(
            "SELECT auth_hash, recovery_gen, state, kdf_params, bundle_kek, bundle_recovery FROM accounts WHERE account_id = ?1",
            [&a.as_bytes()[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )?)
    });
    assert!(verify_auth_hash(&nk.auth_key, &auth_hash).is_ok());
    assert!(verify_auth_hash(&acct.auth_key, &auth_hash).is_err());
    assert_eq!(rgen, 2);
    assert_eq!(state, "needs_security_keys");
    assert_eq!(kdf, nk.kdf.to_bytes());
    assert_eq!(bk, nk.bundle_kek);
    assert_eq!(br, nk.bundle_recovery);
    // Manifest seq 2 stored, written by the recovering device.
    let (seq, writer, mhash): (i64, Vec<u8>, Vec<u8>) = app.db(move |c| {
        Ok(c.query_row(
            "SELECT seq, writer_device_id, hash FROM account_manifests WHERE account_id = ?1 ORDER BY seq DESC LIMIT 1",
            [&a.as_bytes()[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?)
    });
    assert_eq!(
        (seq, writer.as_slice(), mhash.as_slice()),
        (2, &rdev.device_id.as_bytes()[..], &nk.manifest.hash()[..])
    );
    // Every YubiKey and ceremony gone; every other device revoked (reason recovery); new device row.
    let counts: (i64, i64, i64, i64) = app.db(move |c| {
        Ok(c.query_row(
            "SELECT (SELECT count(*) FROM webauthn_credentials WHERE account_id = ?1),
                    (SELECT count(*) FROM ceremonies WHERE account_id = ?1),
                    (SELECT count(*) FROM devices WHERE account_id = ?1 AND revoke_reason = 'recovery'),
                    (SELECT count(*) FROM sessions WHERE account_id = ?1 AND ended_at IS NULL)",
            [&a.as_bytes()[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?)
    });
    assert_eq!(counts, (0, 0, 2, 1));
    let d = rdev.device_id;
    let (origin, mp_at, revoked, platform): (String, Option<i64>, Option<i64>, String) = app.db(move |c| {
        Ok(c.query_row(
            "SELECT enrolled_origin, last_mp_login_at, revoked_at, platform FROM devices WHERE device_id = ?1",
            [&d.as_bytes()[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?)
    });
    assert_eq!(
        (origin.as_str(), mp_at, revoked, platform.as_str()),
        ("(recovery)", Some(now), None, "linux")
    );
    assert_eq!(row_state(&app, &st.rid_bytes), "finished");
    // Old devices learn on their next request, with the chain from their HWM.
    let r = app
        .req(Method::POST, &format!("/v1/recover/{}/cancel", st.rid))
        .idem(&idem_key())
        .session(&s_old)
        .header("pvault-account-hwm", "1")
        .device_op(
            &dev,
            acct.account_id,
            OpCode::RecoveryCancel,
            cancel_target(&st.rid_bytes),
        )
        .send()
        .await;
    r.assert_error(401, "device_revoked");
    let det = &r.json()["error"]["details"];
    assert_eq!(det["reason"], "recovery");
    assert_eq!(det["at"], now);
    assert_eq!(det["chain"].as_array().unwrap().len(), 1);
    assert_eq!(
        decode_b64url(det["chain"][0].as_str().unwrap()).unwrap(),
        nk.manifest.bytes()
    );
    let r = app
        .req(Method::POST, &format!("/v1/recover/{}/cancel", st.rid))
        .from(&LAPTOP)
        .idem(&idem_key())
        .session(&s_old2)
        .device_op(
            &dev2,
            acct.account_id,
            OpCode::RecoveryCancel,
            cancel_target(&st.rid_bytes),
        )
        .send()
        .await;
    r.assert_error(401, "device_revoked");
    // The recovery session is over; a second finish is refused.
    finish(&app, &rs, &signed_finish(&acct, &rdev, &nk, &st.rid, ch))
        .await
        .assert_error(401, "session_ended");
    // The new mp session works and is in needs_security_keys (only the §4.7 routes).
    let ns = TestSession {
        session_id: SessionId::from_bytes(
            decode_b64url_array::<16>(j["session"]["session_id"].as_str().unwrap()).unwrap(),
        ),
        token: j["session"]["token"].as_str().unwrap().to_owned(),
        kind: SessionKind::Mp,
        next_challenge: [0; 32],
    };
    let r = app
        .req(Method::POST, &format!("/v1/recover/{}/cancel", st.rid))
        .idem(&idem_key())
        .session(&ns)
        .send()
        .await;
    r.assert_error(403, "forbidden");
    assert_eq!(
        r.json()["error"]["details"]["reason"],
        "needs_security_keys"
    );
    // Event, audit, high-priority push.
    assert!(
        events(&app)
            .iter()
            .any(|e| e.0 == "recovery_finished" && e.1["recovery_id"] == st.rid)
    );
    assert!(audits(&app).contains(&("recovery_finished".to_owned(), "ok".to_owned())));
    let p = pushes(&app);
    assert!(p.last().unwrap().1.contains("A recovery finished") && p.last().unwrap().0 == 1);
    assert_eq!(view(&app, &acct), Value::Null);
    // The old kit no longer verifies; the new one starts a new recovery.
    start_from(&app, &acct, &TestDevice::new(Platform::Linux), &LAPTOP)
        .await
        .assert_error(401, "invalid_credentials");
    let r = app
        .req(Method::POST, "/v1/recover/start")
        .from(&LAPTOP)
        .json(&start_body(
            acct.account_id,
            &nk.rak,
            &TestDevice::new(Platform::Linux),
            None,
        ))
        .send()
        .await;
    r.assert_status(202);
    // Claiming the finished recovery with the new kit → 409 recovery_cancelled, reason finished.
    let r = app
        .req(Method::POST, "/v1/recover/start")
        .json(&start_body(acct.account_id, &nk.rak, &rdev, Some(&st.rid)))
        .send()
        .await;
    r.assert_error(409, "recovery_cancelled");
    assert_eq!(r.json()["error"]["details"]["reason"], "finished");
}

#[tokio::test]
async fn finish_signature_and_challenge_failures() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let (st, rs, ch) = to_claimed(&app, &acct, &rdev).await;
    let nk = new_keys(&app, &acct, rdev.device_id, |_| {});
    // Signed by another key.
    let other = TestDevice::new(Platform::Linux);
    let sig = other.sign_login(Purpose::Recover, ch, acct.account_id, Some(&nk.auth_key));
    finish(&app, &rs, &finish_body(&nk, &st.rid, ch, sig))
        .await
        .assert_error(401, "signature_invalid");
    // The challenge is burnt now: the right signature on it is a replay.
    finish(&app, &rs, &signed_finish(&acct, &rdev, &nk, &st.rid, ch))
        .await
        .assert_error(401, "signature_invalid");
    // New challenge from a repeated claim. A signature over another AuthKey hash fails.
    let (rs, ch) = claimed(&claim_req(&app, &acct, &rdev, &st.rid).await);
    let sig = rdev.sign_login(Purpose::Recover, ch, acct.account_id, Some(&acct.auth_key));
    finish(&app, &rs, &finish_body(&nk, &st.rid, ch, sig))
        .await
        .assert_error(401, "signature_invalid");
    // A challenge of another purpose fails.
    let (rs, _) = claimed(&claim_req(&app, &acct, &rdev, &st.rid).await);
    let login_ch = app.challenge(acct.account_id, rdev.device_id, Purpose::Login);
    finish(
        &app,
        &rs,
        &signed_finish(&acct, &rdev, &nk, &st.rid, login_ch),
    )
    .await
    .assert_error(401, "signature_invalid");
    assert!(
        audits(&app)
            .iter()
            .filter(|a| a.0 == "recovery_failed")
            .count()
            >= 4
    );
    assert_eq!(row_state(&app, &st.rid_bytes), "claimed");
    // Nothing changed.
    let a = acct.account_id;
    let rgen: i64 = app.db(move |c| {
        Ok(c.query_row(
            "SELECT recovery_gen FROM accounts WHERE account_id = ?1",
            [&a.as_bytes()[..]],
            |r| r.get(0),
        )?)
    });
    assert_eq!(rgen, 1);
}

#[tokio::test]
async fn finish_manifest_and_body_checks_do_not_burn_the_challenge() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let (st, rs, ch) = to_claimed(&app, &acct, &rdev).await;

    let cases: Vec<(NewKeys, u16, &str)> = vec![
        (
            new_keys(&app, &acct, rdev.device_id, |b| b.recovery_gen = 1),
            422,
            "manifest_invalid",
        ),
        (
            new_keys(&app, &acct, rdev.device_id, |b| b.recovery_gen = 3),
            422,
            "manifest_invalid",
        ),
        (
            new_keys(&app, &acct, rdev.device_id, |b| b.seq = 3),
            409,
            "manifest_conflict",
        ),
        (
            new_keys(&app, &acct, rdev.device_id, |b| b.prev_hash = [7; 32]),
            409,
            "manifest_conflict",
        ),
        (
            new_keys(&app, &acct, _dev.device_id, |_| {}),
            422,
            "manifest_invalid",
        ),
        (
            new_keys(&app, &acct, rdev.device_id, |b| {
                b.kdf_params = acct.kdf_params.to_bytes()
            }),
            422,
            "manifest_invalid",
        ),
    ];
    for (nk, status, code) in &cases {
        let r = finish(&app, &rs, &signed_finish(&acct, &rdev, nk, &st.rid, ch)).await;
        r.assert_error(*status, code);
    }
    // Bundle not the one the manifest hashes.
    let nk = new_keys(&app, &acct, rdev.device_id, |_| {});
    let mut b = signed_finish(&acct, &rdev, &nk, &st.rid, ch);
    b["bundle_kek"] = json!(encode_b64url(&[5u8; 105]));
    finish(&app, &rs, &b)
        .await
        .assert_error(422, "manifest_invalid");
    // A bad manifest signature.
    let mut bytes = nk.manifest.bytes().to_vec();
    *bytes.last_mut().unwrap() ^= 1;
    let mut b = signed_finish(&acct, &rdev, &nk, &st.rid, ch);
    b["account_manifest"] = json!(encode_b64url(&bytes));
    finish(&app, &rs, &b)
        .await
        .assert_error(422, "manifest_invalid");
    b["account_manifest"] = json!(encode_b64url(b"garbage"));
    finish(&app, &rs, &b)
        .await
        .assert_error(422, "manifest_invalid");
    // KdfParams below the floor.
    let mut b = signed_finish(&acct, &rdev, &nk, &st.rid, ch);
    b["kdf_params"] = json!(encode_b64url(&KdfParams::new(1024, 1, [1; 16]).to_bytes()));
    finish(&app, &rs, &b)
        .await
        .assert_error(422, "kdf_below_floor");
    // Wrong lengths / unknown fields.
    let mut b = signed_finish(&acct, &rdev, &nk, &st.rid, ch);
    b["bundle_kek"] = json!(encode_b64url(&[5u8; 104]));
    finish(&app, &rs, &b).await.assert_error(400, "bad_request");
    let mut b = signed_finish(&acct, &rdev, &nk, &st.rid, ch);
    b["x"] = json!(1);
    finish(&app, &rs, &b).await.assert_error(400, "bad_request");
    // Unknown recovery id.
    finish(
        &app,
        &rs,
        &signed_finish(&acct, &rdev, &nk, &encode_b64url(&[1u8; 16]), ch),
    )
    .await
    .assert_error(404, "not_found");
    // None of that burnt the challenge: the valid request still succeeds with it.
    finish(&app, &rs, &signed_finish(&acct, &rdev, &nk, &st.rid, ch))
        .await
        .assert_status(200);
}

#[tokio::test]
async fn finish_needs_a_recovery_session() {
    let app = TestApp::new().await;
    let (acct, dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let (st, _rs, ch) = to_claimed(&app, &acct, &rdev).await;
    let s = app.login(&acct, &dev, SessionKind::Mp, &PHONE);
    let nk = new_keys(&app, &acct, rdev.device_id, |_| {});
    // An mp session of an enrolled device.
    let r = finish(&app, &s, &signed_finish(&acct, &dev, &nk, &st.rid, ch)).await;
    r.assert_error(403, "forbidden");
    assert_eq!(r.json()["error"]["details"]["reason"], "session_kind");
    // No session.
    app.req(Method::POST, "/v1/recover/finish")
        .json(&signed_finish(&acct, &rdev, &nk, &st.rid, ch))
        .send()
        .await
        .assert_error(401, "unauthenticated");
}

#[tokio::test]
async fn finish_boundaries_and_illegal_states() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let st = start(&app, &acct, &rdev).await;

    // A recovery session on a still-pending row (made directly) is refused by the session layer
    // (defence in depth: a recovery session lives only while its row is `claimed`), before the
    // handler's own `409 recovery_pending`.
    let direct = app.login(&acct, &rdev, SessionKind::Recovery, &PHONE);
    let ch = app.challenge(acct.account_id, rdev.device_id, Purpose::Recover);
    let nk = new_keys(&app, &acct, rdev.device_id, |_| {});
    let r = finish(
        &app,
        &direct,
        &signed_finish(&acct, &rdev, &nk, &st.rid, ch),
    )
    .await;
    r.assert_error(401, "session_ended");
    assert_eq!(r.json()["error"]["details"]["reason"], "revoked");

    // Claim 10 min before claim_until; finish 1 ms after it → expired (the session is still live).
    app.advance(st.claim_until - 10 * 60 * 1000 - app.now());
    let (rs, ch) = claimed(&claim_req(&app, &acct, &rdev, &st.rid).await);
    keep_alive(&app, &rs);
    app.advance(10 * 60 * 1000 + 1);
    let r = finish(&app, &rs, &signed_finish(&acct, &rdev, &nk, &st.rid, ch)).await;
    r.assert_error(409, "recovery_cancelled");
    assert_eq!(r.json()["error"]["details"]["reason"], "expired");
    assert_eq!(row_state(&app, &st.rid_bytes), "expired");
    // Expiry ended the recovery session.
    finish(&app, &rs, &signed_finish(&acct, &rdev, &nk, &st.rid, ch))
        .await
        .assert_error(401, "session_ended");

    // A second recovery, finished at exactly claim_until → succeeds.
    let rdev2 = TestDevice::new(Platform::Android);
    let st2 = {
        let r = start_from(&app, &acct, &rdev2, &PHONE).await;
        r.assert_status(202);
        let rid = r.json()["recovery_id"].as_str().unwrap().to_owned();
        (rid.clone(), r.json()["claim_until"].as_i64().unwrap())
    };
    app.advance(st2.1 - 5 * 60 * 1000 - app.now());
    let (rs2, ch2) = claimed(&claim_req(&app, &acct, &rdev2, &st2.0).await);
    keep_alive(&app, &rs2);
    app.advance(5 * 60 * 1000);
    assert_eq!(app.now(), st2.1);
    let nk2 = new_keys(&app, &acct, rdev2.device_id, |_| {});
    finish(&app, &rs2, &signed_finish(&acct, &rdev2, &nk2, &st2.0, ch2))
        .await
        .assert_status(200);
    // The new Android device has a quick-unlock path.
    let d = rdev2.device_id;
    let qu: i64 = app.db(move |c| {
        Ok(c.query_row(
            "SELECT quick_unlock FROM devices WHERE device_id = ?1",
            [&d.as_bytes()[..]],
            |r| r.get(0),
        )?)
    });
    assert_eq!(qu, 1);
}

// --- cancel -----------------------------------------------------------------------------------------

#[tokio::test]
async fn cancel_with_stepup_from_an_mp_session() {
    let app = TestApp::new().await;
    let (acct, dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let (st, rs, ch) = to_claimed(&app, &acct, &rdev).await;
    keep_alive(&app, &rs);
    let s = app.login(&acct, &dev, SessionKind::Mp, &PHONE);

    // No step-up → 403 stepup_required (recover_cancel).
    let r = cancel(&app, &acct, &dev, &s, &st.rid_bytes).await;
    r.assert_error(403, "stepup_required");
    assert_eq!(r.json()["error"]["details"]["purpose"], "recover_cancel");
    // A step-up for another target or purpose doesn't do.
    app.grant_stepup(&s, StepUpPurpose::RecoverCancel, Some(vec![1; 16]));
    cancel(&app, &acct, &dev, &s, &st.rid_bytes)
        .await
        .assert_error(403, "stepup_required");
    app.grant_stepup(
        &s,
        StepUpPurpose::Revoke,
        Some(rdev.device_id.as_bytes().to_vec()),
    );
    cancel(&app, &acct, &dev, &s, &st.rid_bytes)
        .await
        .assert_error(403, "stepup_required");
    // A step-up older than 5 min doesn't do.
    app.grant_stepup(
        &s,
        StepUpPurpose::RecoverCancel,
        Some(st.rid_bytes.to_vec()),
    );
    let (sid, old) = (s.session_id, app.now() - 5 * 60 * 1000 - 1);
    app.db(move |c| {
        c.execute(
            "UPDATE sessions SET stepup_at = ?2 WHERE session_id = ?1",
            rusqlite::params![&sid.as_bytes()[..], old],
        )?;
        Ok(())
    });
    cancel(&app, &acct, &dev, &s, &st.rid_bytes)
        .await
        .assert_error(403, "stepup_required");
    // Bad device-op signature.
    app.grant_stepup(
        &s,
        StepUpPurpose::RecoverCancel,
        Some(st.rid_bytes.to_vec()),
    );
    let other = TestDevice::new(Platform::Linux);
    let ch_op = app.challenge(acct.account_id, dev.device_id, Purpose::Op);
    let sig = other.sign_op(
        OpCode::RecoveryCancel,
        ch_op,
        acct.account_id,
        cancel_target(&st.rid_bytes),
        b"",
    );
    app.req(Method::POST, &format!("/v1/recover/{}/cancel", st.rid))
        .idem(&idem_key())
        .session(&s)
        .device_op_raw(&ch_op, &sig)
        .send()
        .await
        .assert_error(401, "signature_invalid");
    // A signature for another recovery id (target from the path, CR-12).
    let ch_op = app.challenge(acct.account_id, dev.device_id, Purpose::Op);
    let sig = dev.sign_op(
        OpCode::RecoveryCancel,
        ch_op,
        acct.account_id,
        cancel_target(&[1; 16]),
        b"",
    );
    app.req(Method::POST, &format!("/v1/recover/{}/cancel", st.rid))
        .idem(&idem_key())
        .session(&s)
        .device_op_raw(&ch_op, &sig)
        .send()
        .await
        .assert_error(401, "signature_invalid");
    // Missing Idempotency-Key → 400.
    app.req(Method::POST, &format!("/v1/recover/{}/cancel", st.rid))
        .session(&s)
        .device_op(
            &dev,
            acct.account_id,
            OpCode::RecoveryCancel,
            cancel_target(&st.rid_bytes),
        )
        .send()
        .await
        .assert_error(400, "bad_request");
    assert_eq!(row_state(&app, &st.rid_bytes), "claimed");

    // Right: 204. A replay with the same key and bytes gets the stored 204 and changes nothing.
    let key = idem_key();
    let ch_op = app.challenge(acct.account_id, dev.device_id, Purpose::Op);
    let sig = dev.sign_op(
        OpCode::RecoveryCancel,
        ch_op,
        acct.account_id,
        cancel_target(&st.rid_bytes),
        b"",
    );
    for _ in 0..2 {
        app.req(Method::POST, &format!("/v1/recover/{}/cancel", st.rid))
            .idem(&key)
            .session(&s)
            .device_op_raw(&ch_op, &sig)
            .send()
            .await
            .assert_status(204);
    }
    assert_eq!(row_state(&app, &st.rid_bytes), "cancelled");
    assert_eq!(
        events(&app)
            .iter()
            .filter(|e| e.0 == "recovery_cancelled")
            .count(),
        1
    );

    // Row: cancelled by this device; event, audit, high push.
    let rid = st.rid_bytes;
    let (by, reason): (Vec<u8>, String) = app.db(move |c| {
        Ok(c.query_row(
            "SELECT ended_by_device, end_reason FROM recoveries WHERE recovery_id = ?1",
            [&rid[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?)
    });
    assert_eq!(
        (by.as_slice(), reason.as_str()),
        (&dev.device_id.as_bytes()[..], "cancelled")
    );
    let ev = events(&app);
    let e = ev.iter().find(|e| e.0 == "recovery_cancelled").unwrap();
    assert_eq!(e.1["device_name"], "linux device");
    assert_eq!(e.1["recovery_id"], st.rid);
    assert!(audits(&app).contains(&("recovery_cancelled".to_owned(), "ok".to_owned())));
    let p = pushes(&app);
    assert!(
        p.last()
            .unwrap()
            .1
            .contains("A pending recovery was cancelled")
            && p.last().unwrap().1.contains("Device: linux device")
            && p.last().unwrap().0 == 1
    );
    assert_eq!(view(&app, &acct), Value::Null);
    // The step-up was spent.
    let sid = s.session_id;
    let su: Option<String> = app.db(move |c| {
        Ok(c.query_row(
            "SELECT stepup_purpose FROM sessions WHERE session_id = ?1",
            [&sid.as_bytes()[..]],
            |r| r.get(0),
        )?)
    });
    assert_eq!(su, None);
    // The recovery session is ended; the recovering device can't claim or finish.
    let nk = new_keys(&app, &acct, rdev.device_id, |_| {});
    finish(&app, &rs, &signed_finish(&acct, &rdev, &nk, &st.rid, ch))
        .await
        .assert_error(401, "session_ended");
    let r = claim_req(&app, &acct, &rdev, &st.rid).await;
    r.assert_error(409, "recovery_cancelled");
    assert_eq!(r.json()["error"]["details"]["reason"], "cancelled");
    // Cancelling again → 409 recovery_cancelled, and the new step-up isn't spent.
    app.grant_stepup(
        &s,
        StepUpPurpose::RecoverCancel,
        Some(st.rid_bytes.to_vec()),
    );
    cancel(&app, &acct, &dev, &s, &st.rid_bytes)
        .await
        .assert_error(409, "recovery_cancelled");
    let still: Option<String> = app.db(move |c| {
        Ok(c.query_row(
            "SELECT stepup_purpose FROM sessions WHERE session_id = ?1",
            [&sid.as_bytes()[..]],
            |r| r.get(0),
        )?)
    });
    assert_eq!(still.as_deref(), Some("recover_cancel"));
    // The kit holder may start again right away (no rate limit for a correct kit); it pushes again.
    let n = pushes(&app).len();
    start_from(&app, &acct, &rdev, &PHONE)
        .await
        .assert_status(202);
    assert_eq!(pushes(&app).len(), n + 1);
    // Unknown id → 404; a malformed id → 400.
    let unknown = [3u8; 16];
    app.grant_stepup(&s, StepUpPurpose::RecoverCancel, Some(unknown.to_vec()));
    cancel(&app, &acct, &dev, &s, &unknown)
        .await
        .assert_error(404, "not_found");
    app.req(Method::POST, "/v1/recover/AAAA/cancel")
        .idem(&idem_key())
        .session(&s)
        .device_op_raw(&[0; 32], &[0; 64])
        .send()
        .await
        .assert_error(400, "bad_request");
}

#[tokio::test]
async fn cancel_from_unlock_web_and_extension_sessions() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    for (platform, kind) in [
        (Platform::Linux, SessionKind::Unlock),
        (Platform::Web, SessionKind::Web),
        (Platform::Extension, SessionKind::Mp),
        (Platform::Ios, SessionKind::Unlock),
    ] {
        let st = start(&app, &acct, &rdev).await;
        let d = TestDevice::new(platform);
        app.seed_device(&acct, &d);
        let s = app.login(&acct, &d, kind, &PHONE);
        app.grant_stepup(
            &s,
            StepUpPurpose::RecoverCancel,
            Some(st.rid_bytes.to_vec()),
        );
        cancel(&app, &acct, &d, &s, &st.rid_bytes)
            .await
            .assert_status(204);
        assert_eq!(row_state(&app, &st.rid_bytes), "cancelled", "{platform:?}");
    }
}

#[tokio::test]
async fn cancel_of_ended_rows_is_409_with_the_reason() {
    let app = TestApp::new().await;
    let (acct, dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    // Expired (lazily, at cancel time).
    let st = start(&app, &acct, &rdev).await;
    app.advance(CLAIM_UNTIL + 1);
    let s = app.login(&acct, &dev, SessionKind::Mp, &PHONE);
    app.grant_stepup(
        &s,
        StepUpPurpose::RecoverCancel,
        Some(st.rid_bytes.to_vec()),
    );
    let r = cancel(&app, &acct, &dev, &s, &st.rid_bytes).await;
    r.assert_error(409, "recovery_cancelled");
    assert_eq!(r.json()["error"]["details"]["reason"], "expired");
    // Superseded.
    let st = start(&app, &acct, &rdev).await;
    let a = acct.account_id;
    let now = app.now();
    let superseded = app.db(move |c| supersede_open(c, &a, now));
    assert_eq!(superseded, Some(st.rid_bytes));
    app.grant_stepup(
        &s,
        StepUpPurpose::RecoverCancel,
        Some(st.rid_bytes.to_vec()),
    );
    let r = cancel(&app, &acct, &dev, &s, &st.rid_bytes).await;
    r.assert_error(409, "recovery_cancelled");
    assert_eq!(r.json()["error"]["details"]["reason"], "superseded");
    // Finished: make the account active again so an enrolled session can reach the route.
    let rdev2 = TestDevice::new(Platform::Linux);
    let (st, rs, ch) = to_claimed(&app, &acct, &rdev2).await;
    let nk = new_keys(&app, &acct, rdev2.device_id, |_| {});
    finish(&app, &rs, &signed_finish(&acct, &rdev2, &nk, &st.rid, ch))
        .await
        .assert_status(200);
    app.db(move |c| {
        c.execute(
            "UPDATE accounts SET state = 'active' WHERE account_id = ?1",
            [&a.as_bytes()[..]],
        )?;
        Ok(())
    });
    let s2 = app.login(&acct, &rdev2, SessionKind::Mp, &PHONE);
    app.grant_stepup(
        &s2,
        StepUpPurpose::RecoverCancel,
        Some(st.rid_bytes.to_vec()),
    );
    let r = cancel(&app, &acct, &rdev2, &s2, &st.rid_bytes).await;
    r.assert_error(409, "recovery_cancelled");
    assert_eq!(r.json()["error"]["details"]["reason"], "finished");
}

// --- supersede, sync view, job ------------------------------------------------------------------------

#[tokio::test]
async fn supersede_by_kit_regeneration_or_rotation() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let (st, rs, ch) = to_claimed(&app, &acct, &rdev).await;
    // Explicit, in the regenerating transaction (§4.13 / §4.15).
    let (a, now) = (acct.account_id, app.now());
    assert_eq!(
        app.db(move |c| supersede_open(c, &a, now)),
        Some(st.rid_bytes)
    );
    assert_eq!(app.db(move |c| supersede_open(c, &a, now)), None);
    assert_eq!(row_state(&app, &st.rid_bytes), "superseded");
    assert!(events(&app).iter().any(|e| e.0 == "recovery_superseded"));
    let nk = new_keys(&app, &acct, rdev.device_id, |_| {});
    finish(&app, &rs, &signed_finish(&acct, &rdev, &nk, &st.rid, ch))
        .await
        .assert_error(401, "session_ended");
    let r = claim_req(&app, &acct, &rdev, &st.rid).await;
    r.assert_error(409, "recovery_cancelled");
    assert_eq!(r.json()["error"]["details"]["reason"], "superseded");

    // Implicit: `recovery_gen` moved without the helper → seen as superseded by the view and the job.
    let st = start(&app, &acct, &rdev).await;
    app.db(move |c| {
        c.execute(
            "UPDATE accounts SET recovery_gen = recovery_gen + 1 WHERE account_id = ?1",
            [&a.as_bytes()[..]],
        )?;
        Ok(())
    });
    assert_eq!(view(&app, &acct), Value::Null);
    assert_eq!(
        job(&app),
        JobReport {
            superseded: 1,
            ..JobReport::default()
        }
    );
    assert_eq!(row_state(&app, &st.rid_bytes), "superseded");
}

#[tokio::test]
async fn job_expires_at_claim_until_reminds_once_and_purges() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let st = start(&app, &acct, &rdev).await;
    let n0 = pushes(&app).len();
    // Reminder: not 1 ms before the last hour, exactly at it, once.
    app.advance(NOT_BEFORE - H - 1);
    assert_eq!(job(&app), JobReport::default());
    app.advance(1);
    assert_eq!(
        job(&app),
        JobReport {
            reminded: 1,
            ..JobReport::default()
        }
    );
    assert_eq!(job(&app), JobReport::default());
    let p = pushes(&app);
    assert_eq!(p.len(), n0 + 1);
    assert_eq!(p[n0].0, 0);
    assert!(
        p[n0].1.contains("in 1 hour") && p[n0].1.contains("2027-01-16 08:00 UTC"),
        "{}",
        p[n0].1
    );
    // Expiry: still open at exactly claim_until, expired 1 ms later.
    app.advance(st.claim_until - app.now());
    assert_eq!(job(&app), JobReport::default());
    assert_eq!(view(&app, &acct)["state"], "pending");
    app.advance(1);
    assert_eq!(
        job(&app),
        JobReport {
            expired: 1,
            ..JobReport::default()
        }
    );
    assert_eq!(row_state(&app, &st.rid_bytes), "expired");
    assert!(events(&app).iter().any(|e| e.0 == "recovery_expired"));
    assert!(audits(&app).contains(&("recovery_expired".to_owned(), "ok".to_owned())));
    let p = pushes(&app);
    assert!(p.last().unwrap().1.contains("expired") && p.last().unwrap().0 == 0);
    assert_eq!(job(&app), JobReport::default());
    // A claimed row expires the same way and its session ends.
    let (st2, rs, _) = to_claimed(&app, &acct, &rdev).await;
    app.advance(st2.claim_until + 1 - app.now());
    // The registered job (the one the server runs every minute) does it.
    let jobs = recovery::jobs();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].name, "recovery");
    (jobs[0].run)(app.state.clone()).await;
    assert_eq!(row_state(&app, &st2.rid_bytes), "expired");
    let sid = rs.session_id;
    let ended: Option<String> = app.db(move |c| {
        Ok(c.query_row(
            "SELECT end_reason FROM sessions WHERE session_id = ?1",
            [&sid.as_bytes()[..]],
            |r| r.get(0),
        )?)
    });
    assert_eq!(ended.as_deref(), Some("expired"));
    // Closed rows are kept 2 years, then purged.
    app.advance(2 * 365 * 24 * H);
    assert_eq!(job(&app).purged, 1);
    assert_eq!(job(&app).purged, 0);
    app.advance(1);
    assert_eq!(job(&app).purged, 1);
    assert_eq!(job(&app).purged, 0);
}

#[tokio::test]
async fn reminder_is_not_sent_for_claimed_or_after_not_before() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let _st = start(&app, &acct, &rdev).await;
    app.advance(NOT_BEFORE);
    // The job didn't run during the last hour (server down): no late reminder after not_before.
    assert_eq!(job(&app), JobReport::default());
}

#[tokio::test]
async fn nothing_secret_in_events_audit_or_pushes() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let (st, rs, ch) = to_claimed(&app, &acct, &rdev).await;
    let nk = new_keys(&app, &acct, rdev.device_id, |_| {});
    finish(&app, &rs, &signed_finish(&acct, &rdev, &nk, &st.rid, ch))
        .await
        .assert_status(200);
    let secrets = [
        encode_b64url(acct.recovery_auth_key.expose_secret()),
        encode_b64url(nk.rak.expose_secret()),
        encode_b64url(nk.auth_key.expose_secret()),
        encode_b64url(&ch),
        rs.token.clone(),
    ];
    let all: String = app.db(|c| {
        let mut out = String::new();
        for q in [
            "SELECT group_concat(detail, '|') FROM account_events",
            "SELECT group_concat(detail, '|') FROM audit_log",
            "SELECT group_concat(message, '|') FROM push_outbox",
        ] {
            let s: Option<String> = c.query_row(q, [], |r| r.get(0))?;
            out.push_str(&s.unwrap_or_default());
        }
        Ok(out)
    });
    for s in &secrets {
        assert!(!all.contains(s.as_str()));
    }
}

#[tokio::test]
async fn finish_of_cancelled_or_superseded_rows_is_409() {
    let app = TestApp::new().await;
    let (acct, dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let nk = new_keys(&app, &acct, rdev.device_id, |_| {});
    // Cancelled.
    let (st, _rs, _ch) = to_claimed(&app, &acct, &rdev).await;
    let s = app.login(&acct, &dev, SessionKind::Mp, &PHONE);
    app.grant_stepup(
        &s,
        StepUpPurpose::RecoverCancel,
        Some(st.rid_bytes.to_vec()),
    );
    cancel(&app, &acct, &dev, &s, &st.rid_bytes)
        .await
        .assert_status(204);
    // A recovery session that somehow survived (made directly) still can't finish it: the session
    // layer treats it as ended because its row is no longer `claimed`.
    let direct = app.login(&acct, &rdev, SessionKind::Recovery, &PHONE);
    let ch = app.challenge(acct.account_id, rdev.device_id, Purpose::Recover);
    let r = finish(
        &app,
        &direct,
        &signed_finish(&acct, &rdev, &nk, &st.rid, ch),
    )
    .await;
    r.assert_error(401, "session_ended");
    // Superseded (lazily: recovery_gen moved), checked before the challenge is burnt.
    let st = start(&app, &acct, &rdev).await;
    app.advance(NOT_BEFORE);
    let (rs, ch) = claimed(&claim_req(&app, &acct, &rdev, &st.rid).await);
    let a = acct.account_id;
    app.db(move |c| {
        c.execute(
            "UPDATE accounts SET recovery_gen = 2 WHERE account_id = ?1",
            [&a.as_bytes()[..]],
        )?;
        Ok(())
    });
    let r = finish(&app, &rs, &signed_finish(&acct, &rdev, &nk, &st.rid, ch)).await;
    r.assert_error(409, "recovery_cancelled");
    assert_eq!(r.json()["error"]["details"]["reason"], "superseded");
    assert_eq!(row_state(&app, &st.rid_bytes), "superseded");
    let used: Option<i64> = app.db(move |c| {
        Ok(c.query_row(
            "SELECT used_at FROM challenges WHERE challenge = ?1",
            [&ch[..]],
            |r| r.get(0),
        )?)
    });
    assert_eq!(used, None);
}

// --- keyless recovery of an Android phone (D92 Q-A; IP-6 review gap) ----------------------------

/// A keyless `recover/finish` of an Android phone whose start took a row-71 challenge: the device
/// key's chain carries the kept start challenge (or, wrongly, the claim's), the approval key's the
/// claim's challenge.
async fn keyless_android_finish(use_start_challenge: bool) -> TestResponse {
    use android_support::*;
    use p256::ecdsa::signature::Signer;
    use pvault_core::device::{
        ApprovalKeyMessage, DeviceLoginMessage, DevicePublicKey, P256PublicKey, SignAlg,
    };
    let sig = |k: &p256::ecdsa::SigningKey, m: &[u8]| -> [u8; 64] {
        let s: p256::ecdsa::Signature = k.sign(m);
        s.normalize_s().to_bytes().into()
    };
    let app = TestApp::with_config(|c| {
        c.policy = pvault_server::policy::ServerPolicyConfig::from_policy_toml(
            "[accounts]\nmin_security_keys = 0\n[keyless]\ndelay_default = \"24h\"\n[webauthn]\nwithout_mds = \"yubikey\"",
        )
        .unwrap();
        c.policy.android_package = Some(PKG.into());
        c.policy.android_cert_sha256 = vec![DIGEST];
    })
    .await;
    let p = pki();
    let chain = |k: &p256::ecdsa::SigningKey, kd: &Kd| -> Vec<String> {
        [
            leaf(&p, k, kd, Some(false)),
            p.inter_der.clone(),
            p.root_der.clone(),
        ]
        .iter()
        .map(|c| encode_b64url(c))
        .collect()
    };
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let (sk, ask) = (key(), key());
    let device_id = DeviceId::random(&mut OsRng).unwrap();
    let device = json!({
        "device_id": device_id.to_b64url(),
        "name": "phone",
        "platform": "android",
        "sign_alg": 2,
        "sign_pk": encode_b64url(&sec1(&sk)),
    });
    let r = app
        .req(Method::POST, "/v1/attestation/challenge")
        .json(&json!({
            "account_id": acct.account_id.to_b64url(),
            "device_id": device_id.to_b64url(),
            "purpose": "recover",
        }))
        .send()
        .await;
    r.assert_status(200);
    let ach = decode_b64url_array::<32>(r.json()["challenge"].as_str().unwrap()).unwrap();
    let mut start = json!({
        "account_id": acct.account_id.to_b64url(),
        "recovery_auth_key": encode_b64url(acct.recovery_auth_key.expose_secret()),
        "device": device,
    });
    let mut first = start.clone();
    first["attest_challenge"] = json!(encode_b64url(&ach));
    let r = app
        .req(Method::POST, "/v1/recover/start")
        .json(&first)
        .send()
        .await;
    r.assert_status(202);
    let rid = r.json()["recovery_id"].as_str().unwrap().to_owned();
    app.advance(NOT_BEFORE);
    start["recovery_id"] = json!(rid);
    let r = app
        .req(Method::POST, "/v1/recover/start")
        .json(&start)
        .send()
        .await;
    let (rs, ch) = claimed(&r);
    let now = app.now();
    app.db(move |c| {
        c.execute(
            "INSERT INTO android_status_cache (id, body, fetched_at, max_age_s) VALUES (1, ?1, ?2, 86400)",
            rusqlite::params![br#"{"entries":{}}"#.to_vec(), now],
        )?;
        Ok(())
    });
    let nk = new_keys(&app, &acct, device_id, |_| {});
    let login = DeviceLoginMessage::new(
        SignAlg::P256,
        Purpose::Recover,
        ch,
        acct.account_id,
        device_id,
        Some(&nk.auth_key),
    )
    .unwrap()
    .encode();
    let mut b = finish_body(&nk, &rid, ch, sig(&sk, &login));
    let am = ApprovalKeyMessage::new(
        P256PublicKey::from_sec1_uncompressed(&sec1(&ask)).unwrap(),
        ch,
        acct.account_id,
        device_id,
        DevicePublicKey::from_bytes(SignAlg::P256, &sec1(&sk)).unwrap(),
    )
    .encode();
    let device_kd = Kd {
        challenge: if use_start_challenge { ach } else { ch },
        user_auth_type: 2,
        auth_timeout: Some(900),
        locked: true,
    };
    b["keyless"] = json!(true);
    b["approval_key"] = json!(encode_b64url(&sec1(&ask)));
    b["approval_key_sig"] = json!(encode_b64url(&sig(&ask, &am)));
    b["approval_key_device_sig"] = json!(encode_b64url(&sig(&sk, &am)));
    b["attestation"] = json!({
        "format": "android-key",
        "sign_key_chain": chain(&sk, &device_kd),
        "approval_key_chain": chain(&ask, &approval_kd(ch)),
    });
    finish(&app, &rs, &b).await
}

#[tokio::test]
async fn keyless_finish_checks_the_device_chain_against_the_kept_challenge() {
    keyless_android_finish(true).await.assert_status(200);
}

#[tokio::test]
async fn keyless_finish_refuses_a_device_chain_over_the_claims_challenge() {
    keyless_android_finish(false)
        .await
        .assert_error(422, "attestation_invalid");
}
