//! Device enrolment (api.md §4.4, rows 10–11) and the assertion side of the ceremony object (rows
//! 4–5): D38 origin binding, UV/BE, unknown keys, the sign-counter compare-and-set and `possible_clone`.

mod common;
mod signup_webauthn_support;

use common::{TestApp, TestDevice, TestResponse};
use http::Method;
use pvault_core::device::Purpose;
use pvault_core::encoding::{decode_b64url, encode_b64url};
use pvault_server::db::accounts::{self, AccountState};
use pvault_server::http::role::Platform;
use serde_json::{Value, json};
use signup_webauthn_support as wa;
use signup_webauthn_support::{Account, Key, Knobs, LINUX, WEB};

async fn enrol_begin(app: &TestApp, acct: &Account, dev: &TestDevice) -> TestResponse {
    app.req(Method::POST, "/v1/enrol/begin")
        .json(&json!({
            "account_id": acct.account_id().to_b64url(),
            "auth_key": encode_b64url(acct.kit.auth_key.expose_secret()),
            "device": wa::device_json(dev, "New device"),
        }))
        .send()
        .await
}

fn challenge_of(v: &Value) -> [u8; 32] {
    decode_b64url(v["challenge"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

async fn enrol_finish(
    app: &TestApp,
    acct: &Account,
    dev: &TestDevice,
    begin: &Value,
) -> TestResponse {
    let ch = challenge_of(begin);
    let sig = dev.sign_login(Purpose::Enrol, ch, acct.account_id(), None);
    app.req(Method::POST, "/v1/enrol/finish")
        .json(&json!({
            "ceremony_id": begin["ceremony"]["ceremony_id"],
            "challenge": encode_b64url(&ch),
            "device_sig": encode_b64url(&sig),
        }))
        .send()
        .await
}

/// begin → assertion with `key` → POST (asserts 200) → returns the begin response.
async fn satisfied(app: &TestApp, acct: &mut Account, dev: &TestDevice, key: usize) -> Value {
    let b = enrol_begin(app, acct, dev).await;
    b.assert_status(200);
    let b = b.json();
    let cred = acct.keys[key].assert(
        &b["ceremony"]["options"],
        &Knobs::for_platform(dev.platform),
    );
    wa::post_credential(app, &b["ceremony"], cred)
        .await
        .assert_status(200);
    b
}

fn sign_count(app: &TestApp, key: &Key) -> (i64, Option<i64>) {
    let id = key.cred_id.clone();
    app.db(move |c| {
        Ok(c.query_row(
            "SELECT sign_count, last_used_at FROM webauthn_credentials WHERE credential_id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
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

#[tokio::test]
async fn ios_enrolment_can_use_a_security_key_on_another_authorised_node() {
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let dev = TestDevice::new(Platform::Ios);
    let b = enrol_begin(&app, &acct, &dev).await.json();
    let id = b["ceremony"]["ceremony_id"].as_str().unwrap();
    let path = format!("/v1/ceremonies/{id}");
    let page = app
        .req(Method::GET, &path)
        .from(&common::LAPTOP)
        .send()
        .await
        .json();
    assert_eq!(page["options"], b["ceremony"]["options"]);
    assert_eq!(page["fingerprint"], b["fingerprint"]);
    assert_eq!(page["options"]["userVerification"], "required");
    let cred = acct.keys[0].assert(&page["options"], &Knobs::ok(WEB));
    app.req(Method::POST, &path)
        .from(&common::LAPTOP)
        .json(&json!({ "credential": cred }))
        .send()
        .await
        .assert_status(200);
    let status = wa::get_ceremony(&app, id).await.json();
    assert_eq!(status["satisfied"], true);
    assert_eq!(status["fingerprint"], b["fingerprint"]);
    enrol_finish(&app, &acct, &dev, &b).await.assert_status(200);
    let device = app
        .db(move |c| pvault_server::db::devices::get(c, &dev.device_id))
        .unwrap();
    assert_eq!(device.enrolled_node, common::PHONE.stable_id);
    assert_eq!(device.platform, Platform::Ios);
}

#[tokio::test]
async fn enrol_an_ios_device() {
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let dev = TestDevice::new(Platform::Ios);
    let b = enrol_begin(&app, &acct, &dev).await;
    b.assert_status(200);
    let b = b.json();
    assert_eq!(b["ceremony"]["kind"], "enrol");
    let opts = &b["ceremony"]["options"];
    assert_eq!(opts["userVerification"], "required");
    assert_eq!(opts["rpId"], pvault_core::client::RP_ID);
    assert_eq!(opts["allowCredentials"].as_array().unwrap().len(), 2);
    assert_eq!(b["fingerprint"].as_str().unwrap().len(), 19);
    // The ceremony page sees the device and its fingerprint.
    let g = wa::get_ceremony(&app, b["ceremony"]["ceremony_id"].as_str().unwrap())
        .await
        .json();
    assert_eq!(g["device_name"], "New device");
    assert_eq!(g["platform"], "ios");
    assert_eq!(g["fingerprint"], b["fingerprint"]);

    let cred = acct.keys[1].assert(opts, &Knobs::ok(WEB));
    let r = wa::post_credential(&app, &b["ceremony"], cred).await;
    r.assert_status(200);
    assert_eq!(r.json(), json!({ "satisfied": true }));
    assert_eq!(sign_count(&app, &acct.keys[1]), (1, Some(app.now())));

    let r = enrol_finish(&app, &acct, &dev, &b).await;
    r.assert_status(200);
    let s = r.json();
    assert_eq!(s["session"]["kind"], "mp");
    assert!(s["session"]["token"].is_string());
    let dev_id = dev.device_id;
    let row = app
        .db(move |c| pvault_server::db::devices::get(c, &dev_id))
        .unwrap();
    assert_eq!(row.platform, Platform::Ios);
    assert_eq!(row.enrolled_origin, WEB);
    assert_eq!(
        row.enrolled_with_credential.as_deref(),
        Some(acct.keys[1].cred_id.as_slice())
    );
    assert_eq!(row.enrolled_node, common::PHONE.stable_id);
    assert!(row.quick_unlock);
    assert!(pushes(&app).iter().any(|(_, m)| m.starts_with(
        "A new device was enrolled.\nPlatform: ios.\nDevice: New device\nFrom: iphone\n"
    )));
    let ev: i64 = app.db(|c| {
        Ok(c.query_row(
            "SELECT COUNT(*) FROM account_events WHERE kind = 'device_enrolled'",
            [],
            |r| r.get(0),
        )?)
    });
    assert_eq!(ev, 1);

    // Retry of the processed request (CR-14).
    enrol_finish(&app, &acct, &dev, &b)
        .await
        .assert_error(409, "already_processed");
}

#[tokio::test]
async fn enrol_a_web_viewer_gets_a_cookie_session() {
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let dev = TestDevice::new(Platform::Web);
    let b = satisfied(&app, &mut acct, &dev, 0).await;
    let r = enrol_finish(&app, &acct, &dev, &b).await;
    r.assert_status(200);
    let s = r.json();
    assert_eq!(s["session"]["kind"], "web");
    assert!(s["session"].get("token").is_none());
    let cookie = r.headers.get("set-cookie").unwrap().to_str().unwrap();
    assert!(cookie.starts_with("__Host-pvault=pvs1."));
}

#[tokio::test]
async fn origin_must_fit_the_platform() {
    // D38: an iOS device with the Linux label; a Linux device with the web origin.
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    for (p, origin) in [(Platform::Ios, LINUX), (Platform::Cli, WEB)] {
        let dev = TestDevice::new(p);
        let b = enrol_begin(&app, &acct, &dev).await.json();
        let cred = acct.keys[0].assert(&b["ceremony"]["options"], &Knobs::ok(origin));
        let r = wa::post_credential(&app, &b["ceremony"], cred).await;
        r.assert_error(422, "webauthn_failed");
        assert_eq!(r.json()["error"]["details"]["reason"], "wrong_origin");
    }
    // The extension origin, unless configured, matches nothing.
    let dev = TestDevice::new(Platform::Extension);
    let b = enrol_begin(&app, &acct, &dev).await.json();
    let cred = acct.keys[0].assert(&b["ceremony"]["options"], &Knobs::ok(wa::EXT));
    let r = wa::post_credential(&app, &b["ceremony"], cred).await;
    assert_eq!(r.json()["error"]["details"]["reason"], "wrong_origin");
}

#[tokio::test]
async fn enrol_the_extension_with_its_pinned_origin() {
    let app = wa::app_with_extension().await;
    let mut acct = wa::signup(&app).await;
    let dev = TestDevice::new(Platform::Extension);
    // A browser page (web origin) can't enrol as the extension.
    let b = enrol_begin(&app, &acct, &dev).await.json();
    let cred = acct.keys[0].assert(&b["ceremony"]["options"], &Knobs::ok(WEB));
    let r = wa::post_credential(&app, &b["ceremony"], cred).await;
    assert_eq!(r.json()["error"]["details"]["reason"], "wrong_origin");
    let cred = acct.keys[0].assert(&b["ceremony"]["options"], &Knobs::ok(wa::EXT));
    wa::post_credential(&app, &b["ceremony"], cred)
        .await
        .assert_status(200);
    let r = enrol_finish(&app, &acct, &dev, &b).await;
    r.assert_status(200);
    let dev_id = dev.device_id;
    let row = app
        .db(move |c| pvault_server::db::devices::get(c, &dev_id))
        .unwrap();
    assert_eq!(row.enrolled_origin, wa::EXT);
}

#[tokio::test]
async fn begin_checks_auth_key_account_and_device() {
    let app = wa::app().await;
    let acct = wa::signup(&app).await;
    let dev = TestDevice::new(Platform::Ios);
    // Wrong AuthKey.
    let r = app
        .req(Method::POST, "/v1/enrol/begin")
        .json(&json!({
            "account_id": acct.account_id().to_b64url(),
            "auth_key": encode_b64url(&[5u8; 32]),
            "device": wa::device_json(&dev, "x"),
        }))
        .send()
        .await;
    r.assert_error(401, "invalid_credentials");
    // Unknown account: same answer.
    let r = app
        .req(Method::POST, "/v1/enrol/begin")
        .json(&json!({
            "account_id": encode_b64url(&[1u8; 16]),
            "auth_key": encode_b64url(&[5u8; 32]),
            "device": wa::device_json(&dev, "x"),
        }))
        .send()
        .await;
    r.assert_error(401, "invalid_credentials");
    let failed: i64 = app.db(|c| {
        Ok(c.query_row(
            "SELECT COUNT(*) FROM audit_log WHERE event = 'login_failed'",
            [],
            |r| r.get(0),
        )?)
    });
    assert_eq!(failed, 2);
    // A device id already in use (the sign-up device).
    let r = enrol_begin(&app, &acct, &acct.kit.device).await;
    r.assert_error(400, "bad_request");
    // needs_security_keys (after a recovery) blocks enrolment.
    let a = acct.account_id();
    app.db(move |c| accounts::set_state(c, &a, AccountState::NeedsSecurityKeys));
    enrol_begin(&app, &acct, &dev)
        .await
        .assert_error(403, "forbidden");
}

#[tokio::test]
async fn finish_rejections() {
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let dev = TestDevice::new(Platform::Android);
    // Before the YubiKey step.
    let b = enrol_begin(&app, &acct, &dev).await.json();
    enrol_finish(&app, &acct, &dev, &b)
        .await
        .assert_error(403, "webauthn_required");
    // Unknown ceremony.
    let mut b2 = b.clone();
    b2["ceremony"]["ceremony_id"] = json!(encode_b64url(&[0u8; 16]));
    enrol_finish(&app, &acct, &dev, &b2)
        .await
        .assert_error(404, "not_found");
    // Satisfied; a signature by another key burns the challenge.
    let cred = acct.keys[0].assert(&b["ceremony"]["options"], &Knobs::ok(WEB));
    wa::post_credential(&app, &b["ceremony"], cred)
        .await
        .assert_status(200);
    let other = TestDevice::new(Platform::Android);
    let ch = challenge_of(&b);
    let sig = other.sign_login(Purpose::Enrol, ch, acct.account_id(), None);
    app.req(Method::POST, "/v1/enrol/finish")
        .json(&json!({
            "ceremony_id": b["ceremony"]["ceremony_id"],
            "challenge": encode_b64url(&ch),
            "device_sig": encode_b64url(&sig),
        }))
        .send()
        .await
        .assert_error(401, "signature_invalid");
    enrol_finish(&app, &acct, &dev, &b)
        .await
        .assert_error(401, "signature_invalid");

    // Past the 5-minute TTL.
    let b = satisfied(&app, &mut acct, &dev, 0).await;
    app.advance(5 * 60_000);
    enrol_finish(&app, &acct, &dev, &b)
        .await
        .assert_error(410, "ceremony_expired");
}

#[tokio::test]
async fn assertion_rejections() {
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let dev = TestDevice::new(Platform::Ios);
    let b = enrol_begin(&app, &acct, &dev).await.json();
    let opts = b["ceremony"]["options"].clone();
    let ok = Knobs::ok(WEB);
    let mut cases: Vec<(Knobs, &str)> = Vec::new();
    let mut k = ok.clone();
    k.uv = false;
    cases.push((k, "uv_missing"));
    let mut k = ok.clone();
    k.be = true;
    cases.push((k, "synced_credential"));
    let mut k = ok.clone();
    k.rp_id = "example.com".into();
    cases.push((k, "wrong_rp_id"));
    let mut k = ok.clone();
    k.challenge = Some(encode_b64url(&[1u8; 32]));
    cases.push((k, "invalid_response"));
    for (k, reason) in cases {
        let cred = acct.keys[0].assert(&opts, &k);
        let r = wa::post_credential(&app, &b["ceremony"], cred).await;
        r.assert_error(422, "webauthn_failed");
        assert_eq!(r.json()["error"]["details"]["reason"], reason);
    }
    // A key that isn't registered.
    let cred = Key::new().assert(&opts, &ok);
    let r = wa::post_credential(&app, &b["ceremony"], cred).await;
    assert_eq!(r.json()["error"]["details"]["reason"], "unknown_credential");
    // Five failures on an authenticated ceremony: the (account, node) pair is blocked.
    let cred = acct.keys[0].assert(&opts, &ok);
    wa::post_credential(&app, &b["ceremony"], cred)
        .await
        .assert_error(429, "rate_limited");
    // Another node isn't.
    let cred = acct.keys[0].assert(&opts, &ok);
    let id = b["ceremony"]["ceremony_id"].as_str().unwrap();
    app.req(Method::POST, &format!("/v1/ceremonies/{id}"))
        .json(&json!({ "credential": cred }))
        .from(&common::LAPTOP)
        .send()
        .await
        .assert_status(200);
}

#[tokio::test]
async fn replayed_counter_is_a_possible_clone() {
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let dev = TestDevice::new(Platform::Ios);
    satisfied(&app, &mut acct, &dev, 0).await; // counter 1 stored
    // The key reports 1 again (a clone that copied the key at counter 0).
    acct.keys[0].counter = 0;
    let b = enrol_begin(&app, &acct, &dev).await.json();
    let cred = acct.keys[0].assert(&b["ceremony"]["options"], &Knobs::ok(WEB));
    let r = wa::post_credential(&app, &b["ceremony"], cred).await;
    r.assert_error(422, "webauthn_failed");
    assert_eq!(r.json()["error"]["details"]["reason"], "possible_clone");
    // Pushed at high priority, audited, never removed.
    assert!(pushes(&app).iter().any(|(p, m)| *p == 1
        && m.contains("signature counter went backwards")
        && m.contains("Key: YubiKey 1.")));
    assert_eq!(sign_count(&app, &acct.keys[0]).0, 1);
    let n: i64 = app.db(|c| {
        Ok(c.query_row(
            "SELECT COUNT(*) FROM audit_log WHERE event = 'webauthn_failed' AND detail LIKE '%possible_clone%'",
            [],
            |r| r.get(0),
        )?)
    });
    assert_eq!(n, 1);
}

#[tokio::test]
async fn overlapping_ceremonies_cant_reuse_a_counter() {
    // research/webauthn-spike.md §7: both ceremonies begin at stored counter 0; A finishes with 2;
    // B, whose state still says 0, also with 2: the crate accepts it, our compare-and-set doesn't.
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let (d1, d2) = (
        TestDevice::new(Platform::Ios),
        TestDevice::new(Platform::Android),
    );
    let b1 = enrol_begin(&app, &acct, &d1).await.json();
    let b2 = enrol_begin(&app, &acct, &d2).await.json();
    let mut k = Knobs::ok(WEB);
    k.counter = 2;
    let c1 = acct.keys[0].assert(&b1["ceremony"]["options"], &k);
    wa::post_credential(&app, &b1["ceremony"], c1)
        .await
        .assert_status(200);
    let c2 = acct.keys[0].assert(&b2["ceremony"]["options"], &k);
    let r = wa::post_credential(&app, &b2["ceremony"], c2).await;
    assert_eq!(r.json()["error"]["details"]["reason"], "possible_clone");
    assert_eq!(sign_count(&app, &acct.keys[0]).0, 2);
}

#[tokio::test]
async fn counterless_authenticators_pass() {
    let app = wa::app().await;
    let mut acct = wa::signup(&app).await;
    let mut k = Knobs::ok(WEB);
    k.counter = 0;
    for _ in 0..2 {
        let dev = TestDevice::new(Platform::Ios);
        let b = enrol_begin(&app, &acct, &dev).await.json();
        let cred = acct.keys[1].assert(&b["ceremony"]["options"], &k);
        wa::post_credential(&app, &b["ceremony"], cred)
            .await
            .assert_status(200);
    }
    assert_eq!(sign_count(&app, &acct.keys[1]).0, 0);
}

/// Audit run 1, C5: a node that rotates `account_id` on every `enrol/begin` (so the per-`(account,
/// node)` `AuthKey` counter never fills) is throttled per node, before the dummy Argon2id and before
/// any rate_limits / alert / audit row is written. Before the fix 50 such requests all got 401 and
/// left 3 persistent rows each.
#[tokio::test]
async fn audit_c5_enrol_begin_is_throttled_per_node() {
    use pvault_core::encoding::AccountId;
    let app = wa::app().await;
    let _acct = wa::signup(&app).await;
    let rows = |app: &TestApp| -> (i64, i64) {
        app.db(|c| {
            let audit: i64 = c.query_row(
                "SELECT COUNT(*) FROM audit_log WHERE event = 'login_failed'",
                [],
                |r| r.get(0),
            )?;
            let rl: i64 = c.query_row(
                "SELECT COUNT(*) FROM rate_limits WHERE key LIKE 'login:%' OR key LIKE 'alert:%'",
                [],
                |r| r.get(0),
            )?;
            Ok((audit, rl))
        })
    };
    let before = rows(&app);
    let mut statuses = std::collections::BTreeMap::<u16, u32>::new();
    for i in 0..30u8 {
        let dev = TestDevice::new(Platform::Linux);
        let mut b = [0u8; 16];
        b[0] = 0xA5;
        b[15] = i;
        let r = app
            .req(Method::POST, "/v1/enrol/begin")
            .json(&json!({
                "account_id": AccountId::from_bytes(b).to_b64url(),
                "auth_key": encode_b64url(&[7u8; 32]),
                "device": wa::device_json(&dev, "x"),
            }))
            .send()
            .await;
        *statuses.entry(r.status.as_u16()).or_default() += 1;
    }
    assert_eq!(statuses.get(&401), Some(&10), "{statuses:?}");
    assert_eq!(statuses.get(&429), Some(&20), "{statuses:?}");
    let after = rows(&app);
    // Only the 10 requests inside the limit reached the AuthKey check: 1 audit row and 2
    // rate_limits rows (login + alert) each.
    assert_eq!(after.0 - before.0, 10);
    assert_eq!(after.1 - before.1, 20);
}
