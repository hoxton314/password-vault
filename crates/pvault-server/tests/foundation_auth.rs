//! Sessions, device signatures, step-up, idempotency, `AuthKey` and body handling, exercised through
//! test-only routes mounted under the real `server.sock` middleware.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::routing::{get, post};
use common::*;
use http::Method;
use pvault_core::device::{OpCode, OpTarget, Purpose, StepUpPurpose};
use pvault_core::encoding::{AccountId, DeviceId, encode_b64url};
use pvault_server::auth::authkey::{AuthKeyCheck, verify_auth_key};
use pvault_server::auth::device_sig::{
    AccountPolicyOp, DeviceOp, RecoveryCancelOp, RevokeDeviceOp,
};
use pvault_server::auth::session::{Authed, RefreshableSession, SessionCtx, refresh};
use pvault_server::auth::stepup::check_and_consume;
use pvault_server::db::accounts::AccountState;
use pvault_server::db::devices::RevokeReason;
use pvault_server::db::sessions::{EndReason, SessionKind};
use pvault_server::gate::NodeIdentity;
use pvault_server::http::encoding::{ApiJson, B64, NoBody, WireKey32};
use pvault_server::http::idempotency;
use pvault_server::http::limits::BODY_DEFAULT;
use pvault_server::http::role::{NativeOnly, NativeOrExtension, Platform};
use pvault_server::{ApiResult, AppState};
use serde::Deserialize;
use serde_json::{Value, json};

fn ctx_json(c: &SessionCtx) -> Value {
    json!({ "kind": c.kind.as_str(), "role": c.role.as_str(), "state": c.account_state.as_str() })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyBody {
    mp_max_age_s: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefreshBody {
    challenge: B64<32>,
    device_sig: B64<64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AkBody {
    account_id: AccountId,
    auth_key: WireKey32,
}

fn test_routes(counter: Arc<AtomicU64>) -> Router<AppState> {
    Router::new()
        .route("/v1/test/any", get(|a: Authed| async move { ApiJson(ctx_json(&a)) }))
        .route("/v1/session/test-probe", get(|a: Authed| async move { ApiJson(ctx_json(&a)) }))
        .route(
            "/v1/test/maybe",
            get(|a: Option<Authed>| async move { ApiJson(json!({ "session": a.is_some() })) }),
        )
        .route("/v1/test/native", get(|a: Authed<NativeOnly>| async move { ApiJson(ctx_json(&a)) }))
        .route("/v1/test/fill", get(|a: Authed<NativeOrExtension>| async move { ApiJson(ctx_json(&a)) }))
        .route(
            "/v1/test/refresh",
            post(|State(s): State<AppState>, RefreshableSession(ctx): RefreshableSession, ApiJson(b): ApiJson<RefreshBody>| async move {
                refresh(&s, &ctx, b.challenge.0, b.device_sig.0.to_vec())
                    .await
                    .and_then(|r| r.map_err(|e| e.signature_invalid()))
                    .map(|i| i.into_response_with(json!({})))
            }),
        )
        .route(
            "/v1/test/policy",
            post(|State(s): State<AppState>, a: Authed<NativeOnly>, op: DeviceOp<AccountPolicyOp, PolicyBody>| async move {
                let now = s.now();
                let sid = a.session_id;
                let consumed = s
                    .db
                    .write(move |c| check_and_consume(c, &sid, &op.msg, false, false, now))
                    .await?;
                ApiResult::Ok(ApiJson(json!({ "stepup": consumed.map(|p| p.name()), "v": op.body.mp_max_age_s })))
            }),
        )
        .route(
            "/v1/test/revoke/{id}",
            post(|State(s): State<AppState>, a: Authed, op: DeviceOp<RevokeDeviceOp, NoBody>| async move {
                let now = s.now();
                let sid = a.session_id;
                let consumed = s
                    .db
                    .write(move |c| check_and_consume(c, &sid, &op.msg, false, false, now))
                    .await?;
                ApiResult::Ok(ApiJson(json!({ "stepup": consumed.map(|p| p.name()) })))
            }),
        )
        .route(
            "/v1/test/cancel/{id}",
            post(|_a: Authed, op: DeviceOp<RecoveryCancelOp, NoBody>| async move {
                ApiJson(json!({ "target": encode_b64url(op.target().as_bytes()) }))
            }),
        )
        .route(
            "/v1/test/counter",
            post(move |_a: Authed, ApiJson(v): ApiJson<Value>| {
                let counter = counter.clone();
                async move {
                    if v["fail"] == true {
                        return Err(pvault_server::ApiError::conflict("item_conflict", "x"));
                    }
                    Ok(ApiJson(json!({ "n": counter.fetch_add(1, Ordering::SeqCst) + 1 })))
                }
            })
            .layer(axum::middleware::from_fn(idempotency::required::<BODY_DEFAULT>)),
        )
        .route(
            "/v1/test/authkey",
            post(|State(s): State<AppState>, node: NodeIdentity, ApiJson(b): ApiJson<AkBody>| async move {
                let key = b.auth_key.into_auth_key();
                verify_auth_key(&s, AuthKeyCheck { account_id: b.account_id, node: &node, auth_key: &key, signed_by_device: None })
                    .await
                    .map(|()| ApiJson(json!({ "ok": true })))
            }),
        )
        .route(
            "/v1/test/big",
            post(|ApiJson(v): ApiJson<Value>| async move { ApiJson(json!({ "len": v.to_string().len() })) })
                .layer(DefaultBodyLimit::max(2 << 20)),
        )
        .route(
            "/v1/test/strict",
            post(|ApiJson(_b): ApiJson<PolicyBody>| async move { ApiJson(json!({})) }),
        )
}

async fn app() -> (TestApp, Arc<AtomicU64>) {
    let mut app = TestApp::new().await;
    let counter = Arc::new(AtomicU64::new(0));
    app.mount(test_routes(counter.clone()));
    (app, counter)
}

// --- sessions ---------------------------------------------------------------------------------------

#[tokio::test]
async fn session_lifecycle() {
    let (app, _) = app().await;
    let (_acct, _dev, s) = app.seed_account_with_device("alex");
    let r = app
        .req(Method::GET, "/v1/test/any")
        .session(&s)
        .send()
        .await;
    r.assert_status(200);
    assert_eq!(
        r.json(),
        json!({ "kind": "mp", "role": "native", "state": "active" })
    );

    app.req(Method::GET, "/v1/test/any")
        .send()
        .await
        .assert_error(401, "unauthenticated");
    app.req(Method::GET, "/v1/test/any")
        .bearer("pvs1.x.y")
        .send()
        .await
        .assert_error(401, "unauthenticated");
    // Right session id, wrong secret.
    let forged = format!(
        "pvs1.{}.{}",
        s.session_id.to_b64url(),
        encode_b64url(&[0u8; 32])
    );
    app.req(Method::GET, "/v1/test/any")
        .bearer(&forged)
        .send()
        .await
        .assert_error(401, "unauthenticated");
    // Two Authorization headers.
    app.req(Method::GET, "/v1/test/any")
        .session(&s)
        .session(&s)
        .send()
        .await
        .assert_error(401, "unauthenticated");
    // A non-web session in a cookie.
    app.req(Method::GET, "/v1/test/any")
        .cookie(&s.token)
        .send()
        .await
        .assert_error(401, "unauthenticated");
    // Another node.
    app.req(Method::GET, "/v1/test/any")
        .session(&s)
        .from(&LAPTOP)
        .send()
        .await
        .assert_error(401, "session_node_mismatch");

    // TTL 5 min.
    app.advance(5 * 60 * 1000);
    let r = app
        .req(Method::GET, "/v1/test/any")
        .session(&s)
        .send()
        .await;
    r.assert_error(401, "session_expired");
    assert_eq!(r.json()["error"]["details"]["refreshable"], true);
    // Absolute expiry (14 d).
    app.advance(14 * 24 * 3600 * 1000);
    let r = app
        .req(Method::GET, "/v1/test/any")
        .session(&s)
        .send()
        .await;
    assert_eq!(r.json()["error"]["details"]["refreshable"], false);
}

#[tokio::test]
async fn ended_and_revoked() {
    let (app, _) = app().await;
    let (_acct, dev, s) = app.seed_account_with_device("alex");
    let sid = s.session_id;
    let now = app.now();
    app.db(move |c| pvault_server::db::sessions::end(c, &sid, now, EndReason::Lock));
    let r = app
        .req(Method::GET, "/v1/test/any")
        .session(&s)
        .send()
        .await;
    r.assert_error(401, "session_ended");
    assert_eq!(r.json()["error"]["details"]["reason"], "lock");

    let (acct2, dev2, s2) = app.seed_account_with_device("other");
    let _ = acct2;
    let d = dev2.device_id;
    app.db(move |c| pvault_server::db::devices::revoke(c, &d, now, None, RevokeReason::Recovery));
    let r = app
        .req(Method::GET, "/v1/test/any")
        .session(&s2)
        .header("pvault-account-hwm", "0")
        .send()
        .await;
    r.assert_error(401, "device_revoked");
    let d = &r.json()["error"]["details"];
    assert_eq!(d["reason"], "recovery");
    assert_eq!(d["at"], now);
    assert_eq!(
        d["chain"].as_array().unwrap().len(),
        1,
        "account chain after the HWM"
    );
    let _ = dev;
}

#[tokio::test]
async fn roles_and_web_cookie() {
    let (app, _) = app().await;
    let (acct, _dev, s) = app.seed_account_with_device("alex");
    app.req(Method::GET, "/v1/test/native")
        .session(&s)
        .send()
        .await
        .assert_status(200);

    let ext = TestDevice::new(Platform::Extension);
    app.seed_device(&acct, &ext);
    let se = app.login(&acct, &ext, SessionKind::Mp, &PHONE);
    let r = app
        .req(Method::GET, "/v1/test/native")
        .session(&se)
        .send()
        .await;
    r.assert_error(403, "native_app_required");
    assert_eq!(r.json()["error"]["details"]["role"], "extension");
    app.req(Method::GET, "/v1/test/fill")
        .session(&se)
        .send()
        .await
        .assert_status(200);

    let web = TestDevice::new(Platform::Web);
    app.seed_device(&acct, &web);
    let sw = app.login(&acct, &web, SessionKind::Web, &PHONE);
    app.req(Method::GET, "/v1/test/any")
        .session(&sw)
        .send()
        .await
        .assert_status(200);
    // A web session never works as a bearer token.
    app.req(Method::GET, "/v1/test/any")
        .bearer(&sw.token)
        .send()
        .await
        .assert_error(401, "unauthenticated");
    let r = app
        .req(Method::GET, "/v1/test/fill")
        .session(&sw)
        .send()
        .await;
    r.assert_error(403, "native_app_required");
    assert_eq!(r.json()["error"]["details"]["role"], "web");
}

#[tokio::test]
async fn needs_security_keys_and_recovery_restrictions() {
    let (app, _) = app().await;
    let (acct, _dev, s) = app.seed_account_with_device("alex");
    let a = acct.account_id;
    app.db(move |c| pvault_server::db::accounts::set_state(c, &a, AccountState::NeedsSecurityKeys));
    let r = app
        .req(Method::GET, "/v1/test/any")
        .session(&s)
        .send()
        .await;
    r.assert_error(403, "forbidden");
    assert_eq!(
        r.json()["error"]["details"]["reason"],
        "needs_security_keys"
    );
    let r = app
        .req(Method::GET, "/v1/session/test-probe")
        .session(&s)
        .send()
        .await;
    r.assert_status(200);
    assert_eq!(r.json()["state"], "needs_security_keys");
}

// --- refresh ----------------------------------------------------------------------------------------

#[tokio::test]
async fn refresh_rotates_token() {
    let (app, _) = app().await;
    let (acct, dev, s) = app.seed_account_with_device("alex");
    app.advance(6 * 60 * 1000); // TTL expired: refresh still accepts it
    let sig = dev.sign_login(Purpose::Refresh, s.next_challenge, acct.account_id, None);
    let body =
        json!({ "challenge": encode_b64url(&s.next_challenge), "device_sig": encode_b64url(&sig) });
    let r = app
        .req(Method::POST, "/v1/test/refresh")
        .session(&s)
        .json(&body)
        .send()
        .await;
    r.assert_status(200);
    let j = r.json();
    let new_token = j["session"]["token"].as_str().unwrap().to_owned();
    assert_ne!(new_token, s.token);
    assert_eq!(j["session"]["session_id"], s.session_id.to_b64url());
    // Old token dead at once; new one works.
    app.req(Method::GET, "/v1/test/any")
        .session(&s)
        .send()
        .await
        .assert_error(401, "unauthenticated");
    app.req(Method::GET, "/v1/test/any")
        .bearer(&new_token)
        .send()
        .await
        .assert_status(200);
    // Replaying the used challenge fails.
    let r = app
        .req(Method::POST, "/v1/test/refresh")
        .bearer(&new_token)
        .json(&body)
        .send()
        .await;
    r.assert_error(401, "signature_invalid");
    // A wrong signature over a fresh challenge fails.
    let next: [u8; 32] = pvault_core::encoding::decode_b64url_array(
        j["session"]["next_challenge"].as_str().unwrap(),
    )
    .unwrap();
    let bad = dev.sign_login(Purpose::Unlock, next, acct.account_id, None);
    let body = json!({ "challenge": encode_b64url(&next), "device_sig": encode_b64url(&bad) });
    app.req(Method::POST, "/v1/test/refresh")
        .bearer(&new_token)
        .json(&body)
        .send()
        .await
        .assert_error(401, "signature_invalid");
}

// --- device-op + step-up ----------------------------------------------------------------------------

#[tokio::test]
async fn device_op_and_stepup() {
    let (app, _) = app().await;
    let (acct, dev, s) = app.seed_account_with_device("alex");
    let body = json!({ "mp_max_age_s": 3600 });
    let send = |extra: Option<(StepUpPurpose, Option<Vec<u8>>)>| {
        if let Some((p, t)) = extra {
            app.grant_stepup(&s, p, t);
        }
        app.req(Method::POST, "/v1/test/policy")
            .session(&s)
            .json(&body)
            .device_op(&dev, acct.account_id, OpCode::AccountPolicy, OpTarget::None)
            .send()
    };
    // No step-up → 403 stepup_required{policy}.
    let r = send(None).await;
    r.assert_error(403, "stepup_required");
    assert_eq!(r.json()["error"]["details"]["purpose"], "policy");
    // Wrong purpose.
    send(Some((StepUpPurpose::KitRegen, None)))
        .await
        .assert_error(403, "stepup_required");
    // Right purpose → consumed once.
    let r = send(Some((StepUpPurpose::Policy, None))).await;
    r.assert_status(200);
    assert_eq!(r.json(), json!({ "stepup": "policy", "v": 3600 }));
    send(None).await.assert_error(403, "stepup_required");
    // Expired after 5 min.
    app.grant_stepup(&s, StepUpPurpose::Policy, None);
    app.advance(5 * 60 * 1000 + 1);
    let s2 = app.login(&acct, &dev, SessionKind::Mp, &PHONE);
    let _ = s2;
    // (the old session's TTL also passed; check through the DB helper directly)
    let sid = s.session_id;
    let now = app.now();
    let msg = pvault_core::device::DeviceOpMessage::new(
        pvault_core::device::SignAlg::Ed25519,
        OpCode::AccountPolicy,
        [0; 32],
        acct.account_id,
        dev.device_id,
        OpTarget::None,
        b"{}",
    )
    .unwrap();
    let e = app.state.db.blocking(|c| {
        pvault_server::db::run_tx(
            c,
            |c| check_and_consume(c, &sid, &msg, false, false, now),
            false,
        )
    });
    assert_eq!(e.unwrap_err().code, "stepup_required");
}

#[tokio::test]
async fn device_op_signature_failures() {
    let (app, _) = app().await;
    let (acct, dev, s) = app.seed_account_with_device("alex");
    app.grant_stepup(&s, StepUpPurpose::Policy, None);
    let body = serde_json::to_vec(&json!({ "mp_max_age_s": 3600 })).unwrap();
    let base = || {
        app.req(Method::POST, "/v1/test/policy")
            .session(&s)
            .header("content-type", "application/json")
    };

    // Missing headers.
    base()
        .body(body.clone())
        .send()
        .await
        .assert_error(401, "signature_invalid");
    // Malformed header.
    base()
        .body(body.clone())
        .header("pvault-challenge", "x")
        .header("pvault-device-sig", "y")
        .send()
        .await
        .assert_error(400, "bad_request");

    // Signature over another body.
    let ch = app.challenge(acct.account_id, dev.device_id, Purpose::Op);
    let sig = dev.sign_op(
        OpCode::AccountPolicy,
        ch,
        acct.account_id,
        OpTarget::None,
        b"{\"mp_max_age_s\":7200}",
    );
    base()
        .body(body.clone())
        .device_op_raw(&ch, &sig)
        .send()
        .await
        .assert_error(401, "signature_invalid");
    // The challenge is burnt even though the request failed.
    let sig = dev.sign_op(
        OpCode::AccountPolicy,
        ch,
        acct.account_id,
        OpTarget::None,
        &body,
    );
    base()
        .body(body.clone())
        .device_op_raw(&ch, &sig)
        .send()
        .await
        .assert_error(401, "signature_invalid");
    // Another op code.
    let ch = app.challenge(acct.account_id, dev.device_id, Purpose::Op);
    let sig = dev.sign_op(
        OpCode::RecoveryKit,
        ch,
        acct.account_id,
        OpTarget::None,
        &body,
    );
    base()
        .body(body.clone())
        .device_op_raw(&ch, &sig)
        .send()
        .await
        .assert_error(401, "signature_invalid");
    // A challenge of another purpose.
    let ch = app.challenge(acct.account_id, dev.device_id, Purpose::Login);
    let sig = dev.sign_op(
        OpCode::AccountPolicy,
        ch,
        acct.account_id,
        OpTarget::None,
        &body,
    );
    base()
        .body(body.clone())
        .device_op_raw(&ch, &sig)
        .send()
        .await
        .assert_error(401, "signature_invalid");
    // Expired challenge (60 s).
    let ch = app.challenge(acct.account_id, dev.device_id, Purpose::Op);
    let sig = dev.sign_op(
        OpCode::AccountPolicy,
        ch,
        acct.account_id,
        OpTarget::None,
        &body,
    );
    app.advance(60_000);
    base()
        .body(body.clone())
        .device_op_raw(&ch, &sig)
        .send()
        .await
        .assert_error(401, "signature_invalid");
    // Another device's key.
    let other = TestDevice::new(Platform::Linux);
    let ch = app.challenge(acct.account_id, dev.device_id, Purpose::Op);
    let sig = other.sign_op(
        OpCode::AccountPolicy,
        ch,
        acct.account_id,
        OpTarget::None,
        &body,
    );
    base()
        .body(body.clone())
        .device_op_raw(&ch, &sig)
        .send()
        .await
        .assert_error(401, "signature_invalid");

    // Six failures so far; four more block the device for 15 min (429), even with a good signature.
    for _ in 0..4 {
        base()
            .body(body.clone())
            .device_op_raw(&[1; 32], &[2; 64])
            .send()
            .await;
    }
    let r = base()
        .body(body.clone())
        .device_op(&dev, acct.account_id, OpCode::AccountPolicy, OpTarget::None)
        .send()
        .await;
    r.assert_error(429, "rate_limited");
    assert!(r.headers.contains_key("retry-after"));
    app.advance(15 * 60 * 1000);
    let s = app.login(&acct, &dev, SessionKind::Mp, &PHONE);
    app.grant_stepup(&s, StepUpPurpose::Policy, None);
    app.req(Method::POST, "/v1/test/policy")
        .session(&s)
        .json(&json!({ "mp_max_age_s": 3600 }))
        .device_op(&dev, acct.account_id, OpCode::AccountPolicy, OpTarget::None)
        .send()
        .await
        .assert_status(200);
}

#[tokio::test]
async fn device_op_targets_come_from_the_path() {
    let (app, _) = app().await;
    let (acct, dev, s) = app.seed_account_with_device("alex");
    let other = DeviceId::from_bytes([9; 16]);
    let path = format!("/v1/test/revoke/{}", other.to_b64url());
    // Signed for another target → 401.
    let r = app
        .req(Method::POST, &path)
        .session(&s)
        .device_op(
            &dev,
            acct.account_id,
            OpCode::RevokeDevice,
            OpTarget::Device(dev.device_id),
        )
        .send()
        .await;
    r.assert_error(401, "signature_invalid");
    // Revoking another device needs step-up `revoke` with that exact target.
    app.grant_stepup(
        &s,
        StepUpPurpose::Revoke,
        Some(dev.device_id.as_bytes().to_vec()),
    );
    let r = app
        .req(Method::POST, &path)
        .session(&s)
        .device_op(
            &dev,
            acct.account_id,
            OpCode::RevokeDevice,
            OpTarget::Device(other),
        )
        .send()
        .await;
    r.assert_error(403, "stepup_required");
    app.grant_stepup(&s, StepUpPurpose::Revoke, Some(other.as_bytes().to_vec()));
    let r = app
        .req(Method::POST, &path)
        .session(&s)
        .device_op(
            &dev,
            acct.account_id,
            OpCode::RevokeDevice,
            OpTarget::Device(other),
        )
        .send()
        .await;
    r.assert_status(200);
    assert_eq!(r.json()["stepup"], "revoke");
    // Revoking itself (sign-out) needs no step-up; `{}` is an accepted empty body.
    let own = format!("/v1/test/revoke/{}", dev.device_id.to_b64url());
    let r = app
        .req(Method::POST, &own)
        .session(&s)
        .body("{}")
        .device_op(
            &dev,
            acct.account_id,
            OpCode::RevokeDevice,
            OpTarget::Device(dev.device_id),
        )
        .send()
        .await;
    r.assert_status(200);
    assert_eq!(r.json()["stepup"], json!(null));
    // A malformed path target → 400.
    app.req(Method::POST, "/v1/test/revoke/AAAA")
        .session(&s)
        .device_op_raw(&[0; 32], &[0; 64])
        .send()
        .await
        .assert_error(400, "bad_request");
    // Recovery-cancel target parsing.
    let rid = [5u8; 16];
    let r = app
        .req(
            Method::POST,
            &format!("/v1/test/cancel/{}", encode_b64url(&rid)),
        )
        .session(&s)
        .device_op(
            &dev,
            acct.account_id,
            OpCode::RecoveryCancel,
            OpTarget::Recovery(rid.into()),
        )
        .send()
        .await;
    r.assert_status(200);
    assert_eq!(r.json()["target"], encode_b64url(&rid));
}

// --- idempotency ------------------------------------------------------------------------------------

#[tokio::test]
async fn idempotency_keys() {
    let (app, counter) = app().await;
    let (_acct, _dev, s) = app.seed_account_with_device("alex");
    let (_acct2, _dev2, s2) = app.seed_account_with_device("other");
    let key = idem_key();
    let body = json!({ "x": 1 });
    let send = |s: &TestSession, key: Option<&str>, body: &Value| {
        let mut r = app
            .req(Method::POST, "/v1/test/counter")
            .session(s)
            .json(body);
        if let Some(k) = key {
            r = r.idem(k);
        }
        r.send()
    };
    send(&s, None, &body).await.assert_error(400, "bad_request");
    send(&s, Some("short"), &body)
        .await
        .assert_error(400, "bad_request");
    let r1 = send(&s, Some(&key), &body).await;
    r1.assert_status(200);
    assert_eq!(r1.json()["n"], 1);
    let r2 = send(&s, Some(&key), &body).await;
    r2.assert_status(200);
    assert_eq!(r2.json()["n"], 1);
    assert_eq!(r2.headers["pvault-idempotent-replay"], "1");
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    // Same key, different body.
    send(&s, Some(&key), &json!({ "x": 2 }))
        .await
        .assert_error(422, "idempotency_mismatch");
    // Scoped per account.
    assert_eq!(send(&s2, Some(&key), &body).await.json()["n"], 2);
    // Errors aren't stored.
    let k2 = idem_key();
    send(&s, Some(&k2), &json!({ "fail": true }))
        .await
        .assert_error(409, "item_conflict");
    send(&s, Some(&k2), &json!({ "fail": true }))
        .await
        .assert_error(409, "item_conflict");
    // Without a session the handler's own extractor answers.
    app.req(Method::POST, "/v1/test/counter")
        .json(&body)
        .idem(&key)
        .send()
        .await
        .assert_error(401, "unauthenticated");
    // Kept 24 h.
    app.advance(24 * 3600 * 1000);
    let s3 = app.login(&_acct, &_dev, SessionKind::Mp, &PHONE);
    assert_eq!(send(&s3, Some(&key), &body).await.json()["n"], 3);
}

// --- AuthKey ----------------------------------------------------------------------------------------

#[tokio::test]
async fn auth_key_checks_and_blocks() {
    let (app, _) = app().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let good =
        json!({ "account_id": acct.account_id.to_b64url(), "auth_key": acct.auth_key_b64() });
    let bad =
        json!({ "account_id": acct.account_id.to_b64url(), "auth_key": encode_b64url(&[3u8; 32]) });
    let unknown = json!({ "account_id": AccountId::from_bytes([8; 16]).to_b64url(), "auth_key": acct.auth_key_b64() });
    let post = |b: &Value, node: &Node| {
        app.req(Method::POST, "/v1/test/authkey")
            .from(node)
            .json(b)
            .send()
    };

    post(&good, &PHONE).await.assert_status(200);
    post(&bad, &PHONE)
        .await
        .assert_error(401, "invalid_credentials");
    post(&unknown, &PHONE)
        .await
        .assert_error(401, "invalid_credentials");
    // Success resets the (account, node) counter; then 5 failures block that pair.
    post(&good, &PHONE).await.assert_status(200);
    for _ in 0..5 {
        post(&bad, &PHONE)
            .await
            .assert_error(401, "invalid_credentials");
    }
    post(&good, &PHONE).await.assert_error(429, "rate_limited");
    // Never account-wide: another node is not blocked.
    post(&good, &LAPTOP).await.assert_status(200);
    app.advance(1000);
    post(&good, &PHONE).await.assert_status(200);
    // 10 failures in 24 h across nodes → one Pushover.
    for _ in 0..4 {
        post(&bad, &LAPTOP).await;
    }
    let pushes = app.db(|c| pvault_server::db::push::pending(c, 10));
    assert_eq!(pushes.len(), 1, "{pushes:?}");
    assert!(!pushes[0].message.contains(&acct.auth_key_b64()));
}

// --- bodies and errors ------------------------------------------------------------------------------

#[tokio::test]
async fn bodies() {
    let (app, _) = app().await;
    // Unknown field / wrong type / not JSON → 400, no echo.
    let r = app
        .req(Method::POST, "/v1/test/strict")
        .json(&json!({ "mp_max_age_s": 1, "x": "s3cr3t" }))
        .send()
        .await;
    r.assert_error(400, "bad_request");
    assert!(!String::from_utf8_lossy(&r.body).contains("s3cr3t"));
    app.req(Method::POST, "/v1/test/strict")
        .body("{}")
        .send()
        .await
        .assert_error(400, "bad_request");
    // Default limit 1 MiB → 413; a route with its own limit accepts more.
    let big = json!({ "a": "x".repeat(1 << 20) });
    app.req(Method::POST, "/v1/test/strict")
        .json(&big)
        .send()
        .await
        .assert_error(413, "too_large");
    app.req(Method::POST, "/v1/test/big")
        .json(&big)
        .send()
        .await
        .assert_status(200);
}

#[tokio::test]
async fn optional_session() {
    let (app, _) = app().await;
    let (_acct, _dev, s) = app.seed_account_with_device("alex");
    let r = app.req(Method::GET, "/v1/test/maybe").send().await;
    assert_eq!(r.json()["session"], false, "{:?}", r.json());
    let r = app
        .req(Method::GET, "/v1/test/maybe")
        .session(&s)
        .send()
        .await;
    assert_eq!(r.json()["session"], true);
    // A token that is present but bad is an error, not "no session".
    app.req(Method::GET, "/v1/test/maybe")
        .bearer("pvs1.x.y")
        .send()
        .await
        .assert_error(401, "unauthenticated");
}

#[tokio::test]
async fn recovery_session_is_restricted() {
    let (app, _) = app().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let (a, d, pk, now) = (acct.account_id, rdev.device_id, rdev.sign_pk, app.now());
    app.db(move |c| {
        c.execute(
            "INSERT INTO recoveries (recovery_id, account_id, state, started_at, not_before, claim_until,
                 recovery_gen, device_id, device_name, platform, sign_alg, sign_pk, started_node,
                 started_node_name, claimed_at)
             VALUES (?1, ?2, 'claimed', ?3, ?3, ?3 + 1, 1, ?4, 'new laptop', 'linux', 1, ?5, 'nPHONE1CNTRL', 'iphone', ?3)",
            rusqlite::params![&[3u8; 16][..], &a.as_bytes()[..], now, &d.as_bytes()[..], &pk[..]],
        )?;
        Ok(())
    });
    let rs = app.login(&acct, &rdev, SessionKind::Recovery, &PHONE);
    let r = app
        .req(Method::GET, "/v1/test/any")
        .session(&rs)
        .send()
        .await;
    r.assert_error(403, "forbidden");
    assert_eq!(r.json()["error"]["details"]["reason"], "session_kind");
    let r = app
        .req(Method::GET, "/v1/session/test-probe")
        .session(&rs)
        .send()
        .await;
    r.assert_status(200);
    assert_eq!(r.json()["kind"], "recovery");
    // 30 min absolute lifetime.
    app.advance(30 * 60 * 1000);
    let r = app
        .req(Method::GET, "/v1/session/test-probe")
        .session(&rs)
        .send()
        .await;
    assert_eq!(r.json()["error"]["details"]["refreshable"], false);
}
