//! Security keys (api.md §4.11, rows 19–23), the step-up ceremony kind (§4.9) and the web-login
//! ceremony helpers other modules use.

mod common;
mod signup_webauthn_support;

use common::{TestApp, TestDevice, TestResponse, idem_key};
use http::Method;
use pvault_core::device::{OpCode, OpTarget, SessionId, SignAlg, StepUpPurpose};
use pvault_core::encoding::{AccountId, decode_b64url_array, encode_b64url};
use pvault_server::auth::session::{SessionCtx, TokenTransport};
use pvault_server::auth::stepup;
use pvault_server::db::accounts::{self, AccountState, DEFAULT_MP_MAX_AGE_S};
use pvault_server::db::ceremonies::{self, CeremonyKind, CeremonyRow};
use pvault_server::db::devices::{self, DeviceRow};
use pvault_server::db::sessions::{self, SessionKind};
use pvault_server::gate::NodeIdentity;
use pvault_server::http::role::Platform;
use pvault_server::routes::signup_webauthn::ceremony;
use pvault_server::webauthn::RelyingParty;
use serde_json::{Value, json};
use signup_webauthn_support as wa;
use signup_webauthn_support::{Account, Key, Knobs, LINUX, WEB};

/// A session of `kind` for a device (inserted as enrolment would) of the account.
struct Sess {
    id: SessionId,
    token: String,
    dev_platform: Platform,
}

fn signup_session(acct: &Account) -> Sess {
    Sess {
        id: SessionId::from_bytes(
            decode_b64url_array::<16>(acct.response["session"]["session_id"].as_str().unwrap())
                .unwrap(),
        ),
        token: acct.token().to_owned(),
        dev_platform: Platform::Linux,
    }
}

fn new_session(app: &TestApp, account: AccountId, dev: &TestDevice, kind: SessionKind) -> Sess {
    let now = app.now();
    let row = DeviceRow {
        device_id: dev.device_id,
        account_id: account,
        name: "second".into(),
        platform: dev.platform,
        sign_alg: SignAlg::Ed25519,
        sign_pk: dev.sign_pk.to_vec(),
        quick_unlock: false,
        enrolled_at: now,
        enrolled_with_credential: None,
        enrolled_node: common::PHONE.stable_id.into(),
        last_seen_at: None,
        last_seen_node: None,
        last_mp_login_at: Some(now),
        boot_marker: None,
        revoked_at: None,
        revoked_by: None,
        revoke_reason: None,
        enrolled_origin: WEB.into(),
    };
    let did = dev.device_id;
    app.db(move |c| {
        if devices::get(c, &did)?.is_none() {
            devices::insert(c, &row)?;
        }
        Ok(())
    });
    login(app, account, dev.device_id, kind, dev.platform)
}

fn login(
    app: &TestApp,
    account: AccountId,
    device: pvault_core::encoding::DeviceId,
    kind: SessionKind,
    platform: Platform,
) -> Sess {
    let now = app.now();
    let rng = app.state.rng.clone();
    let issued = app.db(move |c| {
        pvault_server::auth::session::create(
            c,
            rng.as_ref(),
            now,
            &pvault_server::auth::session::NewSession {
                account_id: account,
                device_id: device,
                kind,
                node_stable_id: common::PHONE.stable_id.into(),
                absolute_expires_at: now + DEFAULT_MP_MAX_AGE_S * 1000,
                account_state: AccountState::Active,
            },
        )
    });
    Sess {
        id: issued.session_id,
        token: issued.token().to_owned(),
        dev_platform: platform,
    }
}

fn ctx(app: &TestApp, acct: &Account, s: &Sess) -> SessionCtx {
    let now = app.now();
    SessionCtx {
        session_id: s.id,
        account_id: acct.account_id(),
        device_id: acct.device_id(),
        kind: SessionKind::Mp,
        platform: s.dev_platform,
        role: s.dev_platform.role(),
        sign_alg: SignAlg::Ed25519,
        sign_pk: acct.kit.device.sign_pk.to_vec(),
        account_state: AccountState::Active,
        node: NodeIdentity {
            node_stable_id: common::PHONE.stable_id.into(),
            node_name: common::PHONE.name.into(),
            peer_ip: common::PHONE.addr(),
        },
        created_at: now,
        token_expires_at: now + 300_000,
        absolute_expires_at: now + 3_600_000,
        transport: TokenTransport::Bearer,
        last_used_at: now,
    }
}

/// `stepup/begin` as the auth module does it (validate, then [`ceremony::begin_stepup`]); returns
/// the ceremony JSON.
fn begin_stepup(
    app: &TestApp,
    acct: &Account,
    s: &Sess,
    purpose: &str,
    target: Option<Vec<u8>>,
) -> Value {
    let ctx = ctx(app, acct, s);
    let rp = RelyingParty::from_config(&app.state.config).unwrap();
    let begin = stepup::validate_begin(purpose, target, None).unwrap();
    let rng = app.state.rng.clone();
    let now = app.now();
    app.db(move |c| Ok(ceremony::begin_stepup(c, &rp, rng.as_ref(), now, &ctx, &begin)?.to_json()))
}

/// A full step-up with key `key`.
async fn stepup_with(
    app: &TestApp,
    acct: &mut Account,
    s: &Sess,
    purpose: &str,
    target: Option<Vec<u8>>,
    key: usize,
) {
    let c = begin_stepup(app, acct, s, purpose, target);
    let cred = acct.keys[key].assert(&c["options"], &Knobs::ok(LINUX));
    wa::post_credential(app, &c, cred).await.assert_status(200);
}

async fn key_begin(app: &TestApp, acct: &Account, s: &Sess, auth_key: &[u8]) -> TestResponse {
    app.req(Method::POST, "/v1/security-keys/begin")
        .json(&json!({ "auth_key": encode_b64url(auth_key) }))
        .bearer(&s.token)
        .idem(&idem_key())
        .device_op(
            &acct.kit.device,
            acct.account_id(),
            OpCode::SecurityKeyBegin,
            OpTarget::None,
        )
        .send()
        .await
}

async fn key_finish(
    app: &TestApp,
    acct: &Account,
    s: &Sess,
    ceremony_id: &Value,
    nickname: &str,
) -> TestResponse {
    app.req(Method::POST, "/v1/security-keys/finish")
        .json(&json!({ "ceremony_id": ceremony_id, "nickname": nickname }))
        .bearer(&s.token)
        .idem(&idem_key())
        .device_op(
            &acct.kit.device,
            acct.account_id(),
            OpCode::SecurityKeyFinish,
            OpTarget::None,
        )
        .send()
        .await
}

async fn key_delete(app: &TestApp, acct: &Account, s: &Sess, cred: &[u8]) -> TestResponse {
    app.req(
        Method::DELETE,
        &format!("/v1/security-keys/{}", encode_b64url(cred)),
    )
    .json(&json!({ "auth_key": encode_b64url(acct.kit.auth_key.expose_secret()) }))
    .bearer(&s.token)
    .idem(&idem_key())
    .device_op(
        &acct.kit.device,
        acct.account_id(),
        OpCode::SecurityKeyDelete,
        OpTarget::Credential(cred.to_vec()),
    )
    .send()
    .await
}

fn auth_key(acct: &Account) -> Vec<u8> {
    acct.kit.auth_key.expose_secret().to_vec()
}

/// Adds a third key with the full flow (step-up, begin, ceremony, finish); returns the finish JSON.
async fn add_key(app: &TestApp, acct: &mut Account, s: &Sess, key: Key, nickname: &str) -> Value {
    stepup_with(app, acct, s, "key_add", None, 0).await;
    let b = key_begin(app, acct, s, &auth_key(acct)).await;
    b.assert_status(200);
    let c = b.json()["ceremony"].clone();
    let cred = key.register(&c["options"], &Knobs::ok(LINUX));
    wa::post_credential(app, &c, cred).await.assert_status(200);
    let r = key_finish(app, acct, s, &c["ceremony_id"], nickname).await;
    r.assert_status(200);
    acct.keys.push(key);
    r.json()
}

fn key_count(app: &TestApp) -> i64 {
    app.db(|c| {
        Ok(
            c.query_row("SELECT COUNT(*) FROM webauthn_credentials", [], |r| {
                r.get(0)
            })?,
        )
    })
}

fn audit_count(app: &TestApp, event: &'static str) -> i64 {
    app.db(move |c| {
        Ok(c.query_row(
            "SELECT COUNT(*) FROM audit_log WHERE event = ?1",
            [event],
            |r| r.get(0),
        )?)
    })
}

#[tokio::test]
async fn list_keys() {
    let app = wa::app().await;
    let acct = wa::signup(&app).await;
    let s = signup_session(&acct);
    let r = app
        .req(Method::GET, "/v1/security-keys")
        .bearer(&s.token)
        .send()
        .await;
    r.assert_status(200);
    let v = r.json();
    let keys = v.as_array().unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0]["aaguid"], wa::YK_AAGUID);
    assert_eq!(keys[0]["model"], "YubiKey 5 Series with NFC");
    assert_eq!(keys[0]["created_origin"], LINUX);
    assert!(keys[0]["last_used_at"].is_null());
    // Native apps only (D38).
    for p in [Platform::Web, Platform::Extension] {
        let dev = TestDevice::new(p);
        let kind = if p == Platform::Web {
            SessionKind::Web
        } else {
            SessionKind::Mp
        };
        let s2 = new_session(&app, acct.account_id(), &dev, kind);
        let mut req = app.req(Method::GET, "/v1/security-keys");
        req = if kind == SessionKind::Web {
            req.cookie(&s2.token)
        } else {
            req.bearer(&s2.token)
        };
        req.send().await.assert_error(403, "native_app_required");
    }
}

#[tokio::test]
async fn add_a_key() {
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let s = signup_session(&acct);

    // Without a step-up.
    let r = key_begin(&app, &acct, &s, &auth_key(&acct)).await;
    r.assert_error(403, "stepup_required");
    assert_eq!(r.json()["error"]["details"]["purpose"], "key_add");
    // Without an Idempotency-Key (device-op endpoint, api.md §1.6).
    app.req(Method::POST, "/v1/security-keys/begin")
        .json(&json!({ "auth_key": encode_b64url(&auth_key(&acct)) }))
        .bearer(&s.token)
        .device_op(
            &acct.kit.device,
            acct.account_id(),
            OpCode::SecurityKeyBegin,
            OpTarget::None,
        )
        .send()
        .await
        .assert_error(400, "bad_request");

    stepup_with(&app, &mut acct, &s, "key_add", None, 1).await;
    let sid = s.id;
    let rec = app.db(move |c| sessions::get(c, &sid)).unwrap();
    assert_eq!(rec.stepup_purpose.as_deref(), Some("key_add"));
    assert_eq!(audit_count(&app, "stepup"), 1);
    // Wrong AuthKey: 401, step-up not spent.
    key_begin(&app, &acct, &s, &[9u8; 32])
        .await
        .assert_error(401, "invalid_credentials");
    let idem = idem_key();
    let body = json!({ "auth_key": encode_b64url(&auth_key(&acct)) });
    let ch = app.challenge(
        acct.account_id(),
        acct.device_id(),
        pvault_core::device::Purpose::Op,
    );
    let raw = serde_json::to_vec(&body).unwrap();
    let sig = acct.kit.device.sign_op(
        OpCode::SecurityKeyBegin,
        ch,
        acct.account_id(),
        OpTarget::None,
        &raw,
    );
    let send = || {
        app.req(Method::POST, "/v1/security-keys/begin")
            .json(&body)
            .bearer(&s.token)
            .idem(&idem)
            .device_op_raw(&ch, &sig)
            .send()
    };
    let b = send().await;
    b.assert_status(200);
    // A retry with the same key replays the stored response (the step-up was consumed once).
    let again = send().await;
    again.assert_status(200);
    assert_eq!(again.json(), b.json());
    assert!(again.headers.get("pvault-idempotent-replay").is_some());
    // The step-up is spent.
    key_begin(&app, &acct, &s, &auth_key(&acct))
        .await
        .assert_error(403, "stepup_required");

    let c = b.json()["ceremony"].clone();
    assert_eq!(c["kind"], "key_add");
    assert_eq!(
        c["options"]["excludeCredentials"].as_array().unwrap().len(),
        2
    );
    // A registered key again (authenticator ignored excludeCredentials) is refused.
    let r = wa::post_credential(
        &app,
        &c,
        acct.keys[0].register(&c["options"], &Knobs::ok(LINUX)),
    )
    .await;
    assert_eq!(
        r.json()["error"]["details"]["reason"],
        "excluded_credential"
    );
    let k3 = Key::new();
    wa::post_credential(&app, &c, k3.register(&c["options"], &Knobs::ok(LINUX)))
        .await
        .assert_status(200);
    // Only the session that began it may finish it.
    let other = login(
        &app,
        acct.account_id(),
        acct.device_id(),
        SessionKind::Mp,
        Platform::Linux,
    );
    key_finish(&app, &acct, &other, &c["ceremony_id"], "x")
        .await
        .assert_error(404, "not_found");
    // Bad nickname.
    key_finish(&app, &acct, &s, &c["ceremony_id"], "")
        .await
        .assert_error(400, "bad_request");
    let r = key_finish(&app, &acct, &s, &c["ceremony_id"], "Spare").await;
    r.assert_status(200);
    let v = r.json();
    assert_eq!(v["nickname"], "Spare");
    assert_eq!(v["credential_id"], k3.id_b64());
    assert_eq!(key_count(&app), 3);
    assert_eq!(audit_count(&app, "key_added"), 1);
    let pushed: i64 = app.db(|c| {
        Ok(c.query_row(
            "SELECT COUNT(*) FROM push_outbox WHERE message LIKE 'A security key was added.%Key: Spare (%'",
            [],
            |r| r.get(0),
        )?)
    });
    assert_eq!(pushed, 1);
    // Single use.
    key_finish(&app, &acct, &s, &c["ceremony_id"], "Spare")
        .await
        .assert_error(409, "already_processed");
}

/// Review 2026-11-13, finding 5 (registration ceremony, first answerer wins): the satisfied ceremony
/// and the finish response name the registered key (credential id, fingerprint, AAGUID, model), so the
/// app can compare it with the key its user holds. If someone else answered first with their own
/// key, the user's own answer is refused and the names don't match: the app must not finish (or must
/// delete the key), api.md §4.5.
#[tokio::test]
async fn key_add_names_the_registered_key() {
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let s = signup_session(&acct);

    // The honest case: the user's own key answers, every view shows its fingerprint.
    stepup_with(&app, &mut acct, &s, "key_add", None, 0).await;
    let b = key_begin(&app, &acct, &s, &auth_key(&acct)).await;
    b.assert_status(200);
    let c = b.json()["ceremony"].clone();
    let id = c["ceremony_id"].as_str().unwrap().to_owned();
    assert_eq!(
        wa::get_ceremony(&app, &id).await.json()["registered"],
        Value::Null
    );
    let mine = Key::new();
    let r = wa::post_credential(&app, &c, mine.register(&c["options"], &Knobs::ok(LINUX))).await;
    r.assert_status(200);
    let fp = wa::credential_fingerprint(&mine.cred_id);
    assert_eq!(r.json()["registered"]["credential_fingerprint"], fp);
    let g = wa::get_ceremony(&app, &id).await;
    g.assert_status(200);
    let g = g.json();
    assert_eq!(g["satisfied"], true);
    assert_eq!(g["registered"]["credential_id"], mine.id_b64());
    assert_eq!(g["registered"]["credential_fingerprint"], fp);
    assert_eq!(g["registered"]["aaguid"], wa::YK_AAGUID);
    assert!(
        g["registered"]["model"]
            .as_str()
            .unwrap()
            .contains("YubiKey")
    );
    let f = key_finish(&app, &acct, &s, &c["ceremony_id"], "Mine").await;
    f.assert_status(200);
    assert_eq!(f.json()["credential_fingerprint"], fp);
    // The key list carries it too.
    let list = app
        .req(Method::GET, "/v1/security-keys")
        .bearer(&s.token)
        .send()
        .await;
    list.assert_status(200);
    assert!(
        list.json()
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["credential_fingerprint"] == fp)
    );
    // ... and its COSE public key, byte for byte (owner 2026-11-25, signed key list).
    let listed = list.json();
    let k = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["credential_fingerprint"] == fp)
        .unwrap();
    assert_eq!(k["public_key"], encode_b64url(&mine.cose()));

    // The first-answerer case: someone gated who learnt the ceremony id answers first with their own
    // allowlisted key; the user's answer is refused (the ceremony is already satisfied) and what the
    // server reports doesn't match the user's key.
    stepup_with(&app, &mut acct, &s, "key_add", None, 0).await;
    let b = key_begin(&app, &acct, &s, &auth_key(&acct)).await;
    b.assert_status(200);
    let c = b.json()["ceremony"].clone();
    let id = c["ceremony_id"].as_str().unwrap().to_owned();
    let theirs = Key::new();
    wa::post_credential(&app, &c, theirs.register(&c["options"], &Knobs::ok(LINUX)))
        .await
        .assert_status(200);
    let users = Key::new();
    wa::post_credential(&app, &c, users.register(&c["options"], &Knobs::ok(LINUX)))
        .await
        .assert_error(410, "ceremony_expired");
    let shown =
        wa::get_ceremony(&app, &id).await.json()["registered"]["credential_fingerprint"].clone();
    assert_eq!(shown, wa::credential_fingerprint(&theirs.cred_id));
    assert_ne!(shown, wa::credential_fingerprint(&users.cred_id));
}

#[tokio::test]
async fn unlock_sessions_cant_manage_keys() {
    let app = wa::app().await;
    let acct = wa::signup(&app).await;
    let s = login(
        &app,
        acct.account_id(),
        acct.device_id(),
        SessionKind::Unlock,
        Platform::Linux,
    );
    key_begin(&app, &acct, &s, &auth_key(&acct))
        .await
        .assert_error(403, "forbidden");
    // Reading is fine.
    app.req(Method::GET, "/v1/security-keys")
        .bearer(&s.token)
        .send()
        .await
        .assert_status(200);
}

#[tokio::test]
async fn remove_a_key() {
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let s = signup_session(&acct);
    add_key(&app, &mut acct, &s, Key::new(), "Third").await;
    let k3 = acct.keys[2].cred_id.clone();

    // Without a step-up.
    let r = key_delete(&app, &acct, &s, &k3).await;
    r.assert_error(403, "stepup_required");
    assert_eq!(r.json()["error"]["details"]["purpose"], "key_remove");

    // The key being removed can't satisfy its own step-up (TM-R17): not even offered.
    let c = begin_stepup(&app, &acct, &s, "key_remove", Some(k3.clone()));
    assert_eq!(c["purpose"], "key_remove");
    let allowed = c["options"]["allowCredentials"].as_array().unwrap();
    assert_eq!(allowed.len(), 2);
    assert!(allowed.iter().all(|a| a["id"] != encode_b64url(&k3)));
    let r = wa::post_credential(
        &app,
        &c,
        acct.keys[2].assert(&c["options"], &Knobs::ok(LINUX)),
    )
    .await;
    r.assert_error(422, "webauthn_failed");
    assert_eq!(r.json()["error"]["details"]["reason"], "unknown_credential");
    wa::post_credential(
        &app,
        &c,
        acct.keys[0].assert(&c["options"], &Knobs::ok(LINUX)),
    )
    .await
    .assert_status(200);

    // A step-up for k3 doesn't remove k2 (exact target, crypto §8.2).
    let k2 = acct.keys[1].cred_id.clone();
    key_delete(&app, &acct, &s, &k2)
        .await
        .assert_error(403, "stepup_required");
    // Body credential id must match the path.
    let r = app
        .req(
            Method::DELETE,
            &format!("/v1/security-keys/{}", encode_b64url(&k3)),
        )
        .json(&json!({
            "credential_id": encode_b64url(&k2),
            "auth_key": encode_b64url(&auth_key(&acct)),
        }))
        .bearer(&s.token)
        .idem(&idem_key())
        .device_op(
            &acct.kit.device,
            acct.account_id(),
            OpCode::SecurityKeyDelete,
            OpTarget::Credential(k3.clone()),
        )
        .send()
        .await;
    r.assert_error(400, "bad_request");

    // IP-9 weakness 3 (D97): the removal keeps its step-up as a `key_remove` evidence event.
    let r = key_delete(&app, &acct, &s, &k3).await;
    r.assert_status(200);
    let event_id: [u8; 16] = decode_b64url_array(r.json()["event_id"].as_str().unwrap()).unwrap();
    let account = acct.account_id();
    let ev = app
        .db(move |c| pvault_server::db::evidence::get(c, &account, &event_id))
        .unwrap();
    assert_eq!(ev["kind"], "key_remove");
    assert_eq!(ev["purpose"], "key_remove");
    assert_eq!(ev["target"], encode_b64url(&k3));
    assert_eq!(
        ev["assertion"]["credential_id"],
        encode_b64url(&acct.keys[0].cred_id)
    );
    assert_eq!(key_count(&app), 2);
    assert_eq!(audit_count(&app, "key_removed"), 1);

    // Down to two: 409 min_security_keys, and the step-up isn't spent (rolled back).
    let k1 = acct.keys[0].cred_id.clone();
    stepup_with(&app, &mut acct, &s, "key_remove", Some(k1.clone()), 1).await;
    key_delete(&app, &acct, &s, &k1)
        .await
        .assert_error(409, "min_security_keys");
    let sid = s.id;
    let rec = app.db(move |c| sessions::get(c, &sid)).unwrap();
    assert_eq!(rec.stepup_purpose.as_deref(), Some("key_remove"));
    assert_eq!(key_count(&app), 2);

    // A step-up record made with the key being removed is refused (defence in depth).
    let now = app.now();
    let k1b = k1.clone();
    app.db(move |c| stepup::record(c, &sid, StepUpPurpose::KeyRemove, Some(&k1b), &k1b, now));
    key_delete(&app, &acct, &s, &k1)
        .await
        .assert_error(403, "stepup_required");
}

/// D101 (api.md §4.9): the downgrade's step-up. With one active key left, a `key_remove` step-up
/// for that key lists exactly it (nothing excluded), and its own assertion satisfies the ceremony;
/// with two keys the target stays excluded.
#[tokio::test]
async fn the_last_keys_removal_stepup_lists_exactly_that_key() {
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let s = signup_session(&acct);
    let k1 = acct.keys[0].cred_id.clone();
    let k2 = acct.keys[1].cred_id.clone();
    // Two keys: the target is excluded (TM-R17).
    let c = begin_stepup(&app, &acct, &s, "key_remove", Some(k1.clone()));
    let allowed = c["options"]["allowCredentials"].as_array().unwrap();
    assert_eq!(allowed.len(), 1);
    assert_eq!(allowed[0]["id"], encode_b64url(&k2));
    // One key left (the other removed outside this test's concern).
    let account = acct.account_id();
    let k2b = k2.clone();
    app.db(move |c| {
        c.execute(
            "DELETE FROM webauthn_credentials WHERE account_id = ?1 AND credential_id = ?2",
            rusqlite::params![&account.as_bytes()[..], &k2b[..]],
        )?;
        Ok(())
    });
    let c = begin_stepup(&app, &acct, &s, "key_remove", Some(k1.clone()));
    let allowed = c["options"]["allowCredentials"].as_array().unwrap();
    assert_eq!(allowed.len(), 1);
    assert_eq!(allowed[0]["id"], encode_b64url(&k1));
    let id: [u8; 16] = decode_b64url_array(c["ceremony_id"].as_str().unwrap()).unwrap();
    let row = app.db(move |c| ceremonies::get(c, &id)).unwrap();
    assert_eq!(row.exclude_credential, None);
    wa::post_credential(
        &app,
        &c,
        acct.keys[0].assert(&c["options"], &Knobs::ok(LINUX)),
    )
    .await
    .assert_status(200);
    let sid = s.id;
    let rec = app.db(move |c| sessions::get(c, &sid)).unwrap();
    assert_eq!(rec.stepup_purpose.as_deref(), Some("key_remove"));
    assert_eq!(rec.stepup_credential.as_deref(), Some(k1.as_slice()));
    // Another purpose with one key is unchanged; a key_remove for an unknown id excludes it.
    let c = begin_stepup(&app, &acct, &s, "key_remove", Some(vec![7; 40]));
    let allowed = c["options"]["allowCredentials"].as_array().unwrap();
    assert_eq!(allowed.len(), 1);
    assert_eq!(allowed[0]["id"], encode_b64url(&k1));
}

#[tokio::test]
async fn rename_a_key() {
    let app = wa::app().await;
    let acct = wa::signup(&app).await;
    let s = signup_session(&acct);
    let id = acct.keys[0].id_b64();
    let r = app
        .req(Method::PATCH, &format!("/v1/security-keys/{id}"))
        .json(&json!({ "nickname": "Keychain" }))
        .bearer(&s.token)
        .send()
        .await;
    r.assert_status(200);
    assert_eq!(r.json()["nickname"], "Keychain");
    assert_eq!(audit_count(&app, "key_renamed"), 1);
    app.req(
        Method::PATCH,
        &format!("/v1/security-keys/{}", encode_b64url(&[1u8; 20])),
    )
    .json(&json!({ "nickname": "x" }))
    .bearer(&s.token)
    .send()
    .await
    .assert_error(404, "not_found");
    app.req(Method::PATCH, &format!("/v1/security-keys/{id}"))
        .json(&json!({ "nickname": "a\u{7}b" }))
        .bearer(&s.token)
        .send()
        .await
        .assert_error(400, "bad_request");
}

#[tokio::test]
async fn needs_security_keys_window() {
    // After a recovery (api.md §4.12): no keys, state needs_security_keys; keys are added without a
    // step-up and the second one makes the account active again.
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let s = signup_session(&acct);
    let a = acct.account_id();
    app.db(move |c| {
        c.execute("DELETE FROM webauthn_credentials", [])?;
        accounts::set_state(c, &a, AccountState::NeedsSecurityKeys)
    });
    acct.keys.clear();
    let mut started = Vec::new();
    for _ in 0..2 {
        let b = key_begin(&app, &acct, &s, &auth_key(&acct)).await;
        b.assert_status(200);
        started.push(b.json()["ceremony"].clone());
    }
    // The second ceremony was begun before the first key was registered: a key registered in one
    // open key_add ceremony can't be registered again in the other (api.md §2 rule 1).
    let k = Key::new();
    wa::post_credential(
        &app,
        &started[0],
        k.register(&started[0]["options"], &Knobs::ok(LINUX)),
    )
    .await
    .assert_status(200);
    let r = wa::post_credential(
        &app,
        &started[1],
        k.register(&started[1]["options"], &Knobs::ok(LINUX)),
    )
    .await;
    assert_eq!(
        r.json()["error"]["details"]["reason"],
        "excluded_credential"
    );
    key_finish(&app, &acct, &s, &started[0]["ceremony_id"], "New 1")
        .await
        .assert_status(200);
    assert_eq!(
        app.db(move |c| accounts::state(c, &a)),
        Some(AccountState::NeedsSecurityKeys)
    );
    let k2 = Key::new();
    wa::post_credential(
        &app,
        &started[1],
        k2.register(&started[1]["options"], &Knobs::ok(LINUX)),
    )
    .await
    .assert_status(200);
    key_finish(&app, &acct, &s, &started[1]["ceremony_id"], "New 2")
        .await
        .assert_status(200);
    assert_eq!(
        app.db(move |c| accounts::state(c, &a)),
        Some(AccountState::Active)
    );
    // Active again: key_add needs its step-up.
    key_begin(&app, &acct, &s, &auth_key(&acct))
        .await
        .assert_error(403, "stepup_required");
}

fn placeholder_row(acct: &Account, s: &Sess, kind: CeremonyKind, now: i64) -> CeremonyRow {
    CeremonyRow {
        ceremony_id: rand16(),
        account_id: Some(acct.account_id()),
        kind,
        purpose: (kind == CeremonyKind::Stepup).then(|| "policy".to_owned()),
        window_id: None,
        authenticated: true,
        device_id: Some(acct.device_id()),
        device_name: Some("Test laptop".into()),
        platform: Some("linux".into()),
        sign_alg: Some(1),
        sign_pk: Some(acct.kit.device.sign_pk.to_vec()),
        session_id: Some(s.id),
        exclude_credential: None,
        stepup_target: None,
        bound_challenge: None,
        webauthn_state: Vec::new(),
        satisfied_at: None,
        satisfied_credential: None,
        satisfied_origin: None,
        attestation_result: None,
        created_at: now,
        expires_at: now + ceremonies::CEREMONY_TTL_MS,
        consumed_at: None,
        created_node: common::PHONE.stable_id.into(),
    }
}

fn rand16() -> [u8; 16] {
    use pvault_core::rng::{OsRng, SecureRng};
    OsRng.array::<16>().unwrap()
}

#[tokio::test]
async fn rows_inserted_without_state_start_on_get() {
    // The auth module's step-up / login rows may be inserted with an empty `webauthn_state`; GET
    // starts the assertion once, POST refuses a row nobody started.
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let s = signup_session(&acct);
    let now = app.now();
    let row = placeholder_row(&acct, &s, CeremonyKind::Stepup, now);
    let unstarted = placeholder_row(&acct, &s, CeremonyKind::Stepup, now);
    let (r1, r2) = (row.clone(), unstarted.clone());
    app.db(move |c| {
        ceremonies::insert(c, &r1)?;
        ceremonies::insert(c, &r2)
    });
    let id = encode_b64url(&row.ceremony_id);
    let g = wa::get_ceremony(&app, &id).await;
    g.assert_status(200);
    let g = g.json();
    assert_eq!(g["purpose"], "policy");
    let opts = g["options"].clone();
    assert_eq!(opts["allowCredentials"].as_array().unwrap().len(), 2);
    // A second GET serves the same options.
    assert_eq!(wa::get_ceremony(&app, &id).await.json()["options"], opts);
    let c = json!({ "ceremony_id": id });
    wa::post_credential(&app, &c, acct.keys[0].assert(&opts, &Knobs::ok(LINUX)))
        .await
        .assert_status(200);
    let sid = s.id;
    let rec = app.db(move |c| sessions::get(c, &sid)).unwrap();
    assert_eq!(rec.stepup_purpose.as_deref(), Some("policy"));
    assert_eq!(
        rec.stepup_credential.as_deref(),
        Some(acct.keys[0].cred_id.as_slice())
    );

    let c2 = json!({ "ceremony_id": encode_b64url(&unstarted.ceremony_id) });
    let r = wa::post_credential(&app, &c2, acct.keys[1].assert(&opts, &Knobs::ok(LINUX))).await;
    r.assert_error(422, "webauthn_failed");
    assert_eq!(r.json()["error"]["details"]["reason"], "invalid_response");
}

#[tokio::test]
async fn web_login_ceremony_helpers() {
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let dev = TestDevice::new(Platform::Web);
    new_session(&app, acct.account_id(), &dev, SessionKind::Web);
    let did = dev.device_id;
    let device = app.db(move |c| devices::get(c, &did)).unwrap();
    let rp = RelyingParty::from_config(&app.state.config).unwrap();
    let rng = app.state.rng.clone();
    let now = app.now();
    let node = NodeIdentity {
        node_stable_id: common::PHONE.stable_id.into(),
        node_name: common::PHONE.name.into(),
        peer_ip: common::PHONE.addr(),
    };
    let c = app.db(move |c| {
        Ok(
            ceremony::begin_web_login(c, &rp, rng.as_ref(), now, &device, &[4u8; 32], &node)?
                .to_json(),
        )
    });
    assert_eq!(c["kind"], "login");
    // The web device must answer with the web origin.
    let r = wa::post_credential(
        &app,
        &c,
        acct.keys[0].assert(&c["options"], &Knobs::ok(LINUX)),
    )
    .await;
    assert_eq!(r.json()["error"]["details"]["reason"], "wrong_origin");
    wa::post_credential(
        &app,
        &c,
        acct.keys[0].assert(&c["options"], &Knobs::ok(WEB)),
    )
    .await
    .assert_status(200);
    let id: [u8; 16] = decode_b64url_array(c["ceremony_id"].as_str().unwrap()).unwrap();
    let now = app.now();
    let row = app.db(move |c| ceremony::take_satisfied(c, &id, CeremonyKind::Login, now));
    assert_eq!(row.bound_challenge, Some([4u8; 32]));
    assert_eq!(row.device_id, Some(dev.device_id));
    let r = app.state.db.blocking(|c| {
        pvault_server::db::run_tx(
            c,
            |c| ceremony::take_satisfied(c, &id, CeremonyKind::Login, now),
            false,
        )
    });
    assert_eq!(r.unwrap_err().code, "already_processed");
}

/// crypto §8.2 + api.md §19.4 (orchestrator decisions 2026-11-25): a real `policy` step-up uses the
/// derived challenge, and the keyed policy write keeps its assertion as an evidence event another
/// device can verify with the key it knows.
#[tokio::test]
async fn policy_stepup_evidence_event() {
    use p256::ecdsa::signature::Verifier;
    use sha2::{Digest, Sha256};
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let s = signup_session(&acct);
    stepup_with(&app, &mut acct, &s, "policy", None, 0).await;
    let r = app
        .req(Method::POST, "/v1/account/policy")
        .json(&json!({ "auth_key": encode_b64url(&auth_key(&acct)), "mp_max_age_s": 7200 }))
        .bearer(&s.token)
        .idem(&idem_key())
        .device_op(
            &acct.kit.device,
            acct.account_id(),
            OpCode::AccountPolicy,
            OpTarget::None,
        )
        .send()
        .await;
    r.assert_status(200);
    let id = r.json()["event_id"].as_str().unwrap().to_owned();
    let e = app
        .req(Method::GET, &format!("/v1/account/events/{id}"))
        .bearer(&s.token)
        .send()
        .await;
    e.assert_status(200);
    let e = e.json();
    assert_eq!(e["kind"], "policy_step_up");
    assert_eq!(e["purpose"], "policy");
    assert!(e["target"].is_null());
    let nonce: [u8; 32] = decode_b64url_array(e["nonce"].as_str().unwrap()).unwrap();
    let a = &e["assertion"];
    assert_eq!(a["credential_id"], acct.keys[0].id_b64());
    let dec = |k: &str| pvault_core::encoding::decode_b64url(a[k].as_str().unwrap()).unwrap();
    let (ad, cdj, sig) = (
        dec("authenticator_data"),
        dec("client_data_json"),
        dec("signature"),
    );
    // The challenge the key signed is the derived one.
    let cd: Value = serde_json::from_slice(&cdj).unwrap();
    let want = pvault_server::webauthn::stepup_challenge(
        &nonce,
        StepUpPurpose::Policy,
        &[],
        &acct.account_id(),
        &acct.device_id(),
    );
    assert_eq!(cd["challenge"], encode_b64url(&want));
    assert_eq!(cd["type"], "webauthn.get");
    // ... and the stored signature verifies under the key.
    let mut msg = ad.clone();
    msg.extend(Sha256::digest(&cdj));
    let der = p256::ecdsa::DerSignature::try_from(sig.as_slice()).unwrap();
    acct.keys[0].sk.verifying_key().verify(&msg, &der).unwrap();
    // An unknown id (also what another account's id looks like: the query is per account).
    app.req(
        Method::GET,
        &format!("/v1/account/events/{}", encode_b64url(&[7u8; 16])),
    )
    .bearer(&s.token)
    .send()
    .await
    .assert_error(404, "not_found");
    app.req(Method::GET, "/v1/account/events/AAAA")
        .bearer(&s.token)
        .send()
        .await
        .assert_error(400, "bad_request");
}

async fn bound_post(app: &TestApp, acct: &Account, s: &Sess, h: [u8; 32]) -> common::TestResponse {
    app.req(Method::POST, "/v1/account/policy")
        .json(
            &json!({ "auth_key": encode_b64url(&auth_key(acct)), "mp_max_age_s": 7200,
                       "params_hash": encode_b64url(&h) }),
        )
        .bearer(&s.token)
        .idem(&idem_key())
        .device_op(
            &acct.kit.device,
            acct.account_id(),
            OpCode::AccountPolicy,
            OpTarget::ParamsHash(h),
        )
        .send()
        .await
}

/// IP-4 (orchestrator decision 2026-11-25): a keyed `policy` step-up made for a record's
/// `params_hash` binds the write to it: the device-op target and the body carry the same hash, the
/// evidence event stores it as its target, and a write for another hash is refused.
#[tokio::test]
async fn policy_stepup_is_bound_to_the_params_hash() {
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let s = signup_session(&acct);
    let hash = [0x42u8; 32];
    // A step-up for one hash can't be spent on another.
    stepup_with(&app, &mut acct, &s, "policy", Some(hash.to_vec()), 0).await;
    let r = bound_post(&app, &acct, &s, [0x43; 32]).await;
    assert_eq!(r.status.as_u16(), 403, "{}", r.json());
    // For the same hash: accepted, and the event names it.
    stepup_with(&app, &mut acct, &s, "policy", Some(hash.to_vec()), 0).await;
    let r = bound_post(&app, &acct, &s, hash).await;
    r.assert_status(200);
    let id = r.json()["event_id"].as_str().unwrap().to_owned();
    let e = app
        .req(Method::GET, &format!("/v1/account/events/{id}"))
        .bearer(&s.token)
        .send()
        .await
        .json();
    assert_eq!(e["target"], encode_b64url(&hash));
    // A body hash without the matching device-op target fails the signature check.
    stepup_with(&app, &mut acct, &s, "policy", Some(hash.to_vec()), 0).await;
    let r = app
        .req(Method::POST, "/v1/account/policy")
        .json(
            &json!({ "auth_key": encode_b64url(&auth_key(&acct)), "mp_max_age_s": 7200,
                       "params_hash": encode_b64url(&hash) }),
        )
        .bearer(&s.token)
        .idem(&idem_key())
        .device_op(
            &acct.kit.device,
            acct.account_id(),
            OpCode::AccountPolicy,
            OpTarget::None,
        )
        .send()
        .await;
    assert!(r.status.is_client_error(), "{}", r.json());
}

/// The derived step-up challenge matches IP-4's independent vectors
/// (`crates/pvault-core/tests/vectors/stepup.json` on branch ip-4-linux, generated with hashlib by
/// `tests/vectors/gen/stepup_vectors.py`).
#[test]
fn stepup_challenge_matches_ip4_vectors() {
    let hex = |s: &str| {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    let acct = AccountId::from_bytes([0x11; 16]);
    let dev = pvault_core::encoding::DeviceId::from_bytes([0x22; 16]);
    for (nonce, purpose, target, want) in [
        (
            (0u8..32).collect::<Vec<_>>(),
            StepUpPurpose::KeyRemove,
            vec![0xC1, 0xC2, 0xC3],
            "dd2eb69c5ca6169ccb6c437b7b1bbcf3601d4d1a26eb22c08d1c12d7b7c57dbb",
        ),
        (
            vec![0xAB; 32],
            StepUpPurpose::Policy,
            vec![],
            "1b8f43057efb5f0af36eb35636aa27a13b40d091e83cd6d9824f2b280c110ec3",
        ),
        (
            vec![0x05; 32],
            StepUpPurpose::Revoke,
            vec![0x33; 16],
            "89d79e165819eb0e463b8c6b7221e1649ebd344155089cfb90399b0128bdbaf1",
        ),
    ] {
        let n: [u8; 32] = nonce.try_into().unwrap();
        assert_eq!(
            pvault_server::webauthn::stepup_challenge(&n, purpose, &target, &acct, &dev).to_vec(),
            hex(want)
        );
    }
}

/// SHA-256 of a registration ceremony's challenge: the target of its bound `key_add` step-up.
/// The target of a bound `key_add` step-up: SHA-256(the ceremony's challenge ‖ `cred`'s authData).
fn reg_target(c: &Value, cred: &Value) -> Vec<u8> {
    let o = &c["options"];
    let ch = o["publicKey"]["challenge"]
        .as_str()
        .or_else(|| o["challenge"].as_str())
        .unwrap();
    let auth = pvault_core::policy::keys::registration_auth_data(cred).unwrap();
    pvault_core::policy::keys::key_add_target(
        &pvault_core::encoding::decode_b64url(ch).unwrap(),
        &auth,
    )
    .to_vec()
}

async fn key_begin_bound(app: &TestApp, acct: &Account, s: &Sess) -> TestResponse {
    app.req(Method::POST, "/v1/security-keys/begin")
        .json(&json!({ "auth_key": encode_b64url(&auth_key(acct)), "bound": true }))
        .bearer(&s.token)
        .idem(&idem_key())
        .device_op(
            &acct.kit.device,
            acct.account_id(),
            OpCode::SecurityKeyBegin,
            OpTarget::None,
        )
        .send()
        .await
}

/// IP-4 (D88, crypto §8.2): the bound key add. Begin takes no step-up; finish needs a `key_add`
/// step-up for SHA-256 of this ceremony's challenge, consumes it, and records it with the
/// registration as `key_add` evidence.
#[tokio::test]
async fn bound_key_add_records_the_chain_of_trust() {
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let s = signup_session(&acct);
    let b = key_begin_bound(&app, &acct, &s).await;
    b.assert_status(200);
    let c = b.json()["ceremony"].clone();
    let other = key_begin_bound(&app, &acct, &s).await.json()["ceremony"].clone();
    let key = Key::new();
    let cred = key.register(&c["options"], &Knobs::ok(LINUX));
    wa::post_credential(&app, &c, cred.clone())
        .await
        .assert_status(200);
    // D92 Q-B: the registration's public data goes to the session that started the ceremony only
    // (the page, no session, and another session of the account see `null`).
    let cid = c["ceremony_id"].as_str().unwrap().to_owned();
    let get = |token: Option<&str>| {
        let r = app.req(Method::GET, &format!("/v1/ceremonies/{cid}"));
        let r = match token {
            Some(t) => r.bearer(t),
            None => r,
        };
        async move { r.send().await.json() }
    };
    assert_eq!(get(None).await["registration"], Value::Null);
    let dev = TestDevice::new(Platform::Linux);
    let s2 = new_session(&app, acct.account_id(), &dev, SessionKind::Mp);
    assert_eq!(get(Some(&s2.token)).await["registration"], Value::Null);
    // Nor does a session of another account (review gap).
    let (_, _, s3) = app.seed_account_with_device("mallory");
    let theirs = get(Some(&s3.token)).await;
    assert_eq!(theirs["registration"], Value::Null);
    let mine = get(Some(&s.token)).await;
    assert_eq!(
        mine["registration"]["client_data_json"],
        cred["response"]["clientDataJSON"]
    );
    assert_eq!(
        mine["registration"]["attestation_object"],
        cred["response"]["attestationObject"]
    );
    // No step-up.
    key_finish(&app, &acct, &s, &c["ceremony_id"], "k3")
        .await
        .assert_error(403, "stepup_required");
    // An unbound key_add step-up.
    stepup_with(&app, &mut acct, &s, "key_add", None, 0).await;
    key_finish(&app, &acct, &s, &c["ceremony_id"], "k3")
        .await
        .assert_error(403, "stepup_required");
    // One made for another ceremony's challenge.
    stepup_with(
        &app,
        &mut acct,
        &s,
        "key_add",
        Some(reg_target(&other, &cred)),
        0,
    )
    .await;
    key_finish(&app, &acct, &s, &c["ceremony_id"], "k3")
        .await
        .assert_error(403, "stepup_required");
    // One made for another registration under the same challenge.
    let decoy = Key::new().register(&c["options"], &Knobs::ok(LINUX));
    stepup_with(
        &app,
        &mut acct,
        &s,
        "key_add",
        Some(reg_target(&c, &decoy)),
        0,
    )
    .await;
    key_finish(&app, &acct, &s, &c["ceremony_id"], "k3")
        .await
        .assert_error(403, "stepup_required");
    // A bound step-up can't be spent on an unbound begin.
    stepup_with(
        &app,
        &mut acct,
        &s,
        "key_add",
        Some(reg_target(&c, &cred)),
        0,
    )
    .await;
    key_begin(&app, &acct, &s, &auth_key(&acct))
        .await
        .assert_error(403, "stepup_required");
    // The right one.
    stepup_with(
        &app,
        &mut acct,
        &s,
        "key_add",
        Some(reg_target(&c, &cred)),
        0,
    )
    .await;
    let r = key_finish(&app, &acct, &s, &c["ceremony_id"], "k3").await;
    r.assert_status(200);
    let j = r.json();
    let id = j["event_id"].as_str().expect("event_id").to_owned();
    let e = app
        .req(Method::GET, &format!("/v1/account/events/{id}"))
        .bearer(&s.token)
        .send()
        .await
        .json();
    assert_eq!(e["kind"], "key_add");
    assert_eq!(e["purpose"], "key_add");
    assert_eq!(e["target"], j["credential_id"]);
    assert!(e["assertion"]["signature"].is_string());
    assert!(e["assertion"]["registration"]["client_data_json"].is_string());
    assert!(e["assertion"]["registration"]["attestation_object"].is_string());
    // Spent.
    let sid = s.id;
    let rec = app.db(move |c| sessions::get(c, &sid)).unwrap();
    assert_eq!(rec.stepup_purpose, None);
}

/// A bound finish whose step-up record carries no assertion (set directly, not by a ceremony) has
/// nothing to record as evidence: refused, and the key isn't added.
#[tokio::test]
async fn bound_finish_without_an_assertion_is_refused() {
    let app = wa::app().await;
    let acct = wa::signup(&app).await;
    let s = signup_session(&acct);
    let c = key_begin_bound(&app, &acct, &s).await.json()["ceremony"].clone();
    let cred = Key::new().register(&c["options"], &Knobs::ok(LINUX));
    wa::post_credential(&app, &c, cred.clone())
        .await
        .assert_status(200);
    let before = key_count(&app);
    let (sid, target, now) = (s.id, reg_target(&c, &cred), app.now());
    app.db(move |conn| stepup::record(conn, &sid, StepUpPurpose::KeyAdd, Some(&target), &[7], now));
    key_finish(&app, &acct, &s, &c["ceremony_id"], "k3")
        .await
        .assert_error(403, "stepup_required");
    assert_eq!(key_count(&app), before);
}

/// IP-9 weakness 1 (D97): `stepup/begin` returns the nonce its challenge was derived from, so the
/// client can recompute the challenge for the purpose and target it asked for before it asserts.
#[tokio::test]
async fn stepup_begin_returns_the_nonce_the_client_checks() {
    let app = wa::app().await;
    let acct = wa::signup(&app).await;
    let s = signup_session(&acct);
    let hash = [0x42u8; 32];
    let c = begin_stepup(&app, &acct, &s, "policy", Some(hash.to_vec()));
    let nonce: [u8; 32] = decode_b64url_array(c["stepup_nonce"].as_str().unwrap()).unwrap();
    let check = |purpose, target: &[u8], nonce: Option<&[u8; 32]>| {
        pvault_core::device::check_stepup_options(
            &c["options"],
            nonce,
            purpose,
            target,
            &acct.account_id(),
            &acct.device_id(),
        )
    };
    check(StepUpPurpose::Policy, &hash, Some(&nonce)).unwrap();
    // Another purpose, another target, another nonce or none: refused before any touch.
    for r in [
        check(StepUpPurpose::KeyRemove, &hash, Some(&nonce)),
        check(StepUpPurpose::Policy, &[0x43; 32], Some(&nonce)),
        check(StepUpPurpose::Policy, &[], Some(&nonce)),
        check(StepUpPurpose::Policy, &hash, Some(&[0; 32])),
        check(StepUpPurpose::Policy, &hash, None),
    ] {
        assert_eq!(
            r,
            Err(pvault_core::device::DeviceError::StepUpChallengeMismatch)
        );
    }
    // The real route answers the same shape.
    let r = app
        .req(Method::POST, "/v1/stepup/begin")
        .json(&json!({"purpose": "kit_regen"}))
        .bearer(&s.token)
        .send()
        .await;
    r.assert_status(200);
    let cer = &r.json()["ceremony"];
    let nonce: [u8; 32] = decode_b64url_array(cer["stepup_nonce"].as_str().unwrap()).unwrap();
    pvault_core::device::check_stepup_options(
        &cer["options"],
        Some(&nonce),
        StepUpPurpose::KitRegen,
        &[],
        &acct.account_id(),
        &acct.device_id(),
    )
    .unwrap();
}
