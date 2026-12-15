//! The `auth` feature through the real router (api.md §8 rows 6–9, 12–18): pre-login and its decoy,
//! challenges, MP login (native, extension, web viewer with its ceremony), quick unlock (Ed25519 and
//! P-256 devices), session get/refresh/end, step-up begin, device list/rename/revoke.
//!
//! The ceremonies are real (`signup_webauthn::ceremony::{begin_web_login, begin_stepup}`), so the
//! seeded accounts get a security key ([`signup_webauthn_support::seed_key`]); most tests here then
//! satisfy them directly in the DB (`ceremonies::mark_satisfied`, plus `stepup::record` for step-ups).
//! The full WebAuthn round trip is in `signup_webauthn_*.rs` and `e2e.rs`.

mod common;
mod signup_webauthn_support;

use common::*;
use http::Method;
use p256::ecdsa::signature::Signer;
use pvault_core::device::{
    DeviceLoginMessage, OpCode, OpTarget, Purpose, SessionId, SignAlg, StepUpPurpose,
};
use pvault_core::encoding::{
    AccountId, DeviceId, RecoveryId, decode_b64url, decode_b64url_array, encode_b64url,
};
use pvault_core::kdf::{DEFAULT_M_KIB, DEFAULT_T, KdfParams, prelogin_decoy};
use pvault_core::rng::OsRng;
use pvault_core::secret::SecretArray;
use pvault_server::auth::stepup;
use pvault_server::db::accounts::{AccountState, DEFAULT_MP_MAX_AGE_S};
use pvault_server::db::audit;
use pvault_server::db::ceremonies::{self, CeremonyKind};
use pvault_server::db::devices::{self, DeviceRow, RevokeReason};
use pvault_server::db::sessions::{self, EndReason, SessionKind};
use pvault_server::db::{events, push};
use pvault_server::http::ratelimit::keys;
use pvault_server::http::role::Platform;
use serde_json::{Value, json};

const MIN: i64 = 60_000;
const DAY: i64 = 24 * 3600 * 1000;
const WEB_ORIGIN: &str = pvault_core::client::WEB_ORIGIN;

fn b64(b: &[u8]) -> String {
    encode_b64url(b)
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    decode_b64url_array::<N>(v.as_str().unwrap()).unwrap()
}

/// `POST /v1/auth/challenge` from `node`; the 32 challenge bytes.
async fn challenge_from(
    app: &TestApp,
    account: AccountId,
    device: DeviceId,
    purpose: &str,
    node: &Node,
) -> TestResponse {
    app.req(Method::POST, "/v1/auth/challenge")
        .from(node)
        .json(&json!({ "account_id": account.to_b64url(), "device_id": device.to_b64url(), "purpose": purpose }))
        .send()
        .await
}

async fn challenge(app: &TestApp, account: AccountId, device: DeviceId, purpose: &str) -> [u8; 32] {
    let r = challenge_from(app, account, device, purpose, &PHONE).await;
    r.assert_status(200);
    arr(&r.json()["challenge"])
}

fn login_body(
    acct: &TestAccount,
    dev: &TestDevice,
    ch: [u8; 32],
    boot_marker: Option<[u8; 16]>,
) -> Value {
    let sig = dev.sign_login(Purpose::Login, ch, acct.account_id, Some(&acct.auth_key));
    let mut v = json!({
        "account_id": acct.account_id.to_b64url(),
        "device_id": dev.device_id.to_b64url(),
        "challenge": b64(&ch),
        "auth_key": acct.auth_key_b64(),
        "device_sig": b64(&sig),
    });
    if let Some(m) = boot_marker {
        v["boot_marker"] = json!(b64(&m));
    }
    v
}

async fn post_login(app: &TestApp, body: &Value) -> TestResponse {
    app.req(Method::POST, "/v1/auth/login")
        .json(body)
        .send()
        .await
}

/// The `session` of a 200 login/unlock/refresh response as a [`TestSession`] (web: the cookie).
fn session_of(r: &TestResponse) -> TestSession {
    r.assert_status(200);
    let s = &r.json()["session"];
    let kind = SessionKind::parse(s["kind"].as_str().unwrap()).unwrap();
    let token = if kind == SessionKind::Web {
        assert!(
            s.get("token").is_none(),
            "web session must not carry a token"
        );
        let c = r.headers["set-cookie"].to_str().unwrap();
        assert!(
            c.contains("Secure; HttpOnly; SameSite=Strict; Path=/"),
            "{c}"
        );
        c.split(';')
            .next()
            .unwrap()
            .strip_prefix("__Host-pvault=")
            .unwrap()
            .to_owned()
    } else {
        assert!(r.headers.get("set-cookie").is_none());
        s["token"].as_str().unwrap().to_owned()
    };
    TestSession {
        session_id: SessionId::from_b64url(s["session_id"].as_str().unwrap()).unwrap(),
        token,
        kind,
        next_challenge: arr(&s["next_challenge"]),
    }
}

/// A full MP login through the API (challenge + login) from [`PHONE`].
async fn api_login(
    app: &TestApp,
    acct: &TestAccount,
    dev: &TestDevice,
    boot_marker: Option<[u8; 16]>,
) -> TestSession {
    let ch = challenge(app, acct.account_id, dev.device_id, "login").await;
    session_of(&post_login(app, &login_body(acct, dev, ch, boot_marker)).await)
}

fn device_row(app: &TestApp, dev: DeviceId) -> DeviceRow {
    app.db(move |c| devices::get(c, &dev)).unwrap()
}

fn audit_events(app: &TestApp) -> Vec<(String, String, Value)> {
    app.db(|c| {
        let mut st = c.prepare("SELECT event, outcome, detail FROM audit_log ORDER BY id")?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows
            .into_iter()
            .map(|(e, o, d)| (e, o, serde_json::from_str(&d).unwrap()))
            .collect())
    })
}

fn rate_failures(app: &TestApp, key: String) -> i64 {
    app.db(move |c| {
        Ok(c.query_row(
            "SELECT COALESCE((SELECT failures FROM rate_limits WHERE key = ?1), 0)",
            [key],
            |r| r.get(0),
        )?)
    })
}

/// Satisfies a ceremony as `POST /v1/ceremonies/{id}` would after a verified assertion.
fn satisfy(app: &TestApp, ceremony_id: [u8; 16]) {
    let now = app.now();
    assert!(app.db(move |c| ceremonies::mark_satisfied(
        c,
        &ceremony_id,
        now,
        b"cred-1",
        WEB_ORIGIN,
        None,
        None
    )));
}

// --- P-256 devices ---------------------------------------------------------------------------------

/// An iOS-style device with an ECDSA P-256 `DeviceSignKP` (crypto §8.1: P1363, low-S).
struct P256Device {
    device_id: DeviceId,
    sk: p256::ecdsa::SigningKey,
    pk: Vec<u8>,
}

impl P256Device {
    fn new() -> Self {
        let mut rng = OsRng;
        let seed: [u8; 32] = pvault_core::rng::SecureRng::array(&mut rng).unwrap();
        let sk = p256::ecdsa::SigningKey::from_slice(&seed).unwrap();
        let pk = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        assert_eq!(pk.len(), 65);
        Self {
            device_id: DeviceId::random(&mut rng).unwrap(),
            sk,
            pk,
        }
    }

    fn sign_unlock(&self, ch: [u8; 32], account: AccountId) -> [u8; 64] {
        let msg = DeviceLoginMessage::new(
            SignAlg::P256,
            Purpose::Unlock,
            ch,
            account,
            self.device_id,
            None,
        )
        .unwrap()
        .encode();
        let sig: p256::ecdsa::Signature = self.sk.sign(&msg);
        sig.normalize_s().to_bytes().into()
    }

    fn seed(&self, app: &TestApp, acct: &TestAccount) {
        let row = DeviceRow {
            device_id: self.device_id,
            account_id: acct.account_id,
            name: "iPhone".into(),
            platform: Platform::Ios,
            sign_alg: SignAlg::P256,
            sign_pk: self.pk.clone(),
            quick_unlock: true,
            enrolled_at: app.now(),
            enrolled_with_credential: None,
            enrolled_node: PHONE.stable_id.into(),
            last_seen_at: None,
            last_seen_node: None,
            last_mp_login_at: Some(app.now()),
            boot_marker: Some([5; 16]),
            revoked_at: None,
            revoked_by: None,
            revoke_reason: None,
            enrolled_origin: WEB_ORIGIN.into(),
        };
        app.db(move |c| devices::insert(c, &row));
    }
}

// --- row 6: prelogin --------------------------------------------------------------------------------

#[tokio::test]
async fn prelogin_known_and_decoy() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let pre = |u: &str| {
        app.req(Method::POST, "/v1/prelogin")
            .json(&json!({ "username": u }))
            .send()
    };

    // Known: the stored record, whatever the case of the typed name.
    for name in ["alex", "ALEX", "Alex"] {
        let r = pre(name).await;
        r.assert_status(200);
        let v = r.json();
        assert_eq!(v["account_id"], acct.account_id.to_b64url());
        assert_eq!(v["kdf_params"], b64(&acct.kdf_params.to_bytes()));
    }

    // Unknown: the crypto §2.4 decoy (the harness's decoy_secret is [7; 32]), same shape, stable.
    let r = pre("Bob").await;
    r.assert_status(200);
    let v = r.json();
    let mut keys_known: Vec<String> = pre("alex")
        .await
        .json()
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let mut keys_decoy: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
    keys_known.sort();
    keys_decoy.sort();
    assert_eq!(keys_known, keys_decoy);
    let d = prelogin_decoy(&SecretArray::from_array([7; 32]), "bob");
    assert_eq!(v["account_id"], d.account_id.to_b64url());
    assert_eq!(v["kdf_params"], b64(&d.kdf_params.to_bytes()));
    let p =
        KdfParams::from_bytes(&decode_b64url(v["kdf_params"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!((p.m_kib(), p.t(), p.p()), (DEFAULT_M_KIB, DEFAULT_T, 1));
    assert_eq!(pre("bob").await.json(), v);

    // Not a username at all → 400 (says nothing about accounts); unknown field → 400.
    for bad in ["ab", "zoë", "a b c", &"x".repeat(65), &"y".repeat(300)] {
        pre(bad).await.assert_error(400, "bad_request");
    }
    app.req(Method::POST, "/v1/prelogin")
        .json(&json!({ "username": "alex", "x": 1 }))
        .send()
        .await
        .assert_error(400, "bad_request");
}

#[tokio::test]
async fn prelogin_decoy_leads_to_dummy_verify() {
    let app = TestApp::new().await;
    let (acct, dev, _s) = app.seed_account_with_device("alex");
    let r = app
        .req(Method::POST, "/v1/prelogin")
        .json(&json!({ "username": "nobody" }))
        .send()
        .await;
    let decoy = AccountId::from_b64url(r.json()["account_id"].as_str().unwrap()).unwrap();
    // The client goes on with the decoy account: a challenge is issued, login is a plain
    // invalid_credentials (dummy Argon2id, crypto §2.4), counted on (decoy, node) only.
    let ch = challenge(&app, decoy, dev.device_id, "login").await;
    let mut body = login_body(&acct, &dev, ch, None);
    body["account_id"] = json!(decoy.to_b64url());
    post_login(&app, &body)
        .await
        .assert_error(401, "invalid_credentials");
    assert_eq!(
        rate_failures(&app, keys::auth_key(&decoy, PHONE.stable_id)),
        1
    );
    assert_eq!(
        rate_failures(&app, keys::auth_key(&acct.account_id, PHONE.stable_id)),
        0
    );
}

#[tokio::test]
async fn prelogin_rate_limit() {
    let app = TestApp::new().await;
    for i in 0..30 {
        app.req(Method::POST, "/v1/prelogin")
            .json(&json!({ "username": format!("user{i}") }))
            .send()
            .await
            .assert_status(200);
    }
    let r = app
        .req(Method::POST, "/v1/prelogin")
        .json(&json!({ "username": "user99" }))
        .send()
        .await;
    r.assert_error(429, "rate_limited");
    assert!(r.headers.contains_key("retry-after"));
    // Per node.
    app.req(Method::POST, "/v1/prelogin")
        .from(&LAPTOP)
        .json(&json!({ "username": "user99" }))
        .send()
        .await
        .assert_status(200);
    app.advance(MIN);
    app.req(Method::POST, "/v1/prelogin")
        .json(&json!({ "username": "user99" }))
        .send()
        .await
        .assert_status(200);
}

// --- row 7: auth/challenge ------------------------------------------------------------------------

#[tokio::test]
async fn challenges() {
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("alex");
    let now = app.now();

    for (purpose, ttl) in [("login", MIN), ("unlock", MIN), ("refresh", 10 * MIN)] {
        let r = challenge_from(&app, acct.account_id, dev.device_id, purpose, &PHONE).await;
        r.assert_status(200);
        let v = r.json();
        assert_eq!(arr::<32>(&v["challenge"]).len(), 32);
        assert_eq!(v["expires_at"], now + ttl);
        assert!(v.get("ceremony").is_none());
    }
    // Unknown account and device: same shape.
    let r = challenge_from(
        &app,
        AccountId::from_bytes([9; 16]),
        DeviceId::from_bytes([9; 16]),
        "login",
        &PHONE,
    )
    .await;
    r.assert_status(200);
    assert_eq!(r.json().as_object().unwrap().len(), 2);

    // Purposes with their own endpoints, and nonsense → 400.
    for p in ["enrol", "signup", "recover", "nope", "LOGIN"] {
        challenge_from(&app, acct.account_id, dev.device_id, p, &PHONE)
            .await
            .assert_error(400, "bad_request");
    }

    // `op` needs a session, for the session's own device.
    challenge_from(&app, acct.account_id, dev.device_id, "op", &PHONE)
        .await
        .assert_error(401, "unauthenticated");
    let body = json!({ "account_id": acct.account_id.to_b64url(), "device_id": dev.device_id.to_b64url(), "purpose": "op" });
    let r = app
        .req(Method::POST, "/v1/auth/challenge")
        .session(&s)
        .json(&body)
        .send()
        .await;
    r.assert_status(200);
    let ch: [u8; 32] = arr(&r.json()["challenge"]);
    let row = app
        .db(move |c| pvault_server::db::challenges::get(c, &ch))
        .unwrap();
    assert_eq!(row.purpose, Purpose::Op.code());
    let other = TestDevice::new(Platform::Linux);
    app.seed_device(&acct, &other);
    let mut b2 = body.clone();
    b2["device_id"] = json!(other.device_id.to_b64url());
    app.req(Method::POST, "/v1/auth/challenge")
        .session(&s)
        .json(&b2)
        .send()
        .await
        .assert_error(400, "bad_request");
    // A session token from another node is refused outright.
    app.req(Method::POST, "/v1/auth/challenge")
        .from(&LAPTOP)
        .session(&s)
        .json(&body)
        .send()
        .await
        .assert_error(401, "session_node_mismatch");
}

#[tokio::test]
async fn challenge_rate_limit_per_node() {
    let app = TestApp::new().await;
    let (acct, dev, _s) = app.seed_account_with_device("alex");
    for _ in 0..60 {
        challenge_from(&app, acct.account_id, dev.device_id, "login", &PHONE)
            .await
            .assert_status(200);
    }
    challenge_from(&app, acct.account_id, dev.device_id, "login", &PHONE)
        .await
        .assert_error(429, "rate_limited");
    challenge_from(&app, acct.account_id, dev.device_id, "login", &LAPTOP)
        .await
        .assert_status(200);
}

// --- row 8: login -----------------------------------------------------------------------------------

#[tokio::test]
async fn native_login() {
    let app = TestApp::new().await;
    let (acct, dev, _s) = app.seed_account_with_device("alex");
    app.advance(DAY);
    let marker = [0x42; 16];
    let s = api_login(&app, &acct, &dev, Some(marker)).await;
    assert_eq!(s.kind, SessionKind::Mp);
    let now = app.now();
    let d = device_row(&app, dev.device_id);
    assert_eq!(d.last_mp_login_at, Some(now));
    assert_eq!(d.boot_marker, Some(marker));
    let row = app.db(move |c| sessions::get(c, &s.session_id)).unwrap();
    assert_eq!(row.node_stable_id, PHONE.stable_id);
    assert_eq!(row.absolute_expires_at, now + DEFAULT_MP_MAX_AGE_S * 1000);
    assert_eq!(row.token_expires_at, now + 5 * MIN);

    // The token works; GET /v1/session shows it.
    let r = app.req(Method::GET, "/v1/session").session(&s).send().await;
    r.assert_status(200);
    let v = r.json();
    assert_eq!(v["kind"], "mp");
    assert_eq!(v["role"], "native");
    assert_eq!(v["stepup"], Value::Null);
    assert_eq!(v["account_state"], "active");
    assert!(!r.body.windows(4).any(|w| w == b"pvs1"));

    let ev = audit_events(&app);
    let last = ev.last().unwrap();
    assert_eq!((last.0.as_str(), last.1.as_str()), ("login", "ok"));
    assert_eq!(last.2["kind"], "mp");
    // No secret in the audit log.
    let all = app.db(|c| {
        Ok(
            c.query_row("SELECT group_concat(detail) FROM audit_log", [], |r| {
                r.get::<_, String>(0)
            })?,
        )
    });
    assert!(!all.contains(&acct.auth_key_b64()));
}

#[tokio::test]
async fn login_refusals() {
    let app = TestApp::new().await;
    let (acct, dev, _s) = app.seed_account_with_device("alex");

    // Wrong AuthKey (with a signature over that wrong key: a valid device signature).
    let ch = challenge(&app, acct.account_id, dev.device_id, "login").await;
    let wrong = auth_key_from([3; 32]);
    let sig = dev.sign_login(Purpose::Login, ch, acct.account_id, Some(&wrong));
    let body = json!({
        "account_id": acct.account_id.to_b64url(), "device_id": dev.device_id.to_b64url(),
        "challenge": b64(&ch), "auth_key": b64(wrong.expose_secret()), "device_sig": b64(&sig),
    });
    post_login(&app, &body)
        .await
        .assert_error(401, "invalid_credentials");
    // Counted per (account, node) and, being device-signed, per device (api.md §1.8).
    assert_eq!(
        rate_failures(&app, keys::auth_key(&acct.account_id, PHONE.stable_id)),
        1
    );
    assert_eq!(
        rate_failures(&app, keys::auth_key_device(&dev.device_id)),
        1
    );
    let ev = audit_events(&app);
    assert_eq!(ev.last().unwrap().0, "login_failed");
    assert_eq!(ev.last().unwrap().2["reason"], "auth_key");

    // Replay of a processed request → 409 already_processed (§1.6).
    post_login(&app, &body)
        .await
        .assert_error(409, "already_processed");

    // Never-issued challenge → invalid_credentials.
    let good = login_body(&acct, &dev, [1; 32], None);
    post_login(&app, &good)
        .await
        .assert_error(401, "invalid_credentials");

    // Expired challenge.
    let ch = challenge(&app, acct.account_id, dev.device_id, "login").await;
    app.advance(MIN);
    post_login(&app, &login_body(&acct, &dev, ch, None))
        .await
        .assert_error(401, "invalid_credentials");

    // Wrong purpose (an unlock challenge) and wrong binding (another device's challenge).
    let ch = challenge(&app, acct.account_id, dev.device_id, "unlock").await;
    post_login(&app, &login_body(&acct, &dev, ch, None))
        .await
        .assert_error(401, "invalid_credentials");
    let other = TestDevice::new(Platform::Linux);
    app.seed_device(&acct, &other);
    let ch = challenge(&app, acct.account_id, other.device_id, "login").await;
    post_login(&app, &login_body(&acct, &dev, ch, None))
        .await
        .assert_error(401, "invalid_credentials");

    // Right AuthKey, bad device signature (signed by another key) → signature_invalid, counted.
    let ch = challenge(&app, acct.account_id, dev.device_id, "login").await;
    let mut b = login_body(&acct, &dev, ch, None);
    b["device_sig"] = json!(b64(&other.sign_login(
        Purpose::Login,
        ch,
        acct.account_id,
        Some(&acct.auth_key)
    )));
    post_login(&app, &b)
        .await
        .assert_error(401, "signature_invalid");
    assert_eq!(
        rate_failures(&app, keys::device_sig(&dev.device_id, PHONE.stable_id)),
        1
    );
    // A signature that doesn't bind the AuthKey (zero hash) is refused as well.
    let ch = challenge(&app, acct.account_id, dev.device_id, "login").await;
    let mut b = login_body(&acct, &dev, ch, None);
    let mut msg = DeviceLoginMessage::new(
        SignAlg::Ed25519,
        Purpose::Login,
        ch,
        acct.account_id,
        dev.device_id,
        Some(&acct.auth_key),
    )
    .unwrap()
    .encode();
    let n = msg.len();
    msg[n - 32..].fill(0);
    b["device_sig"] = json!(b64(&dev.seed.sign(&msg)));
    post_login(&app, &b)
        .await
        .assert_error(401, "signature_invalid");

    // Unknown device with the right AuthKey → invalid_credentials.
    let ghost = TestDevice::new(Platform::Linux);
    let ch = challenge(&app, acct.account_id, ghost.device_id, "login").await;
    post_login(&app, &login_body(&acct, &ghost, ch, None))
        .await
        .assert_error(401, "invalid_credentials");

    // Malformed bodies.
    let mut b = login_body(&acct, &dev, [0; 32], None);
    b["auth_key"] = json!("AAAA");
    post_login(&app, &b).await.assert_error(400, "bad_request");
    let mut b = login_body(&acct, &dev, [0; 32], None);
    b["extra"] = json!(1);
    post_login(&app, &b).await.assert_error(400, "bad_request");
    // The response never echoes the key.
    let r = post_login(&app, &b).await;
    assert!(!String::from_utf8_lossy(&r.body).contains(&acct.auth_key_b64()));
}

#[tokio::test]
async fn login_revoked_device() {
    let app = TestApp::new().await;
    let (acct, dev, _s) = app.seed_account_with_device("alex");
    let at = app.now();
    let id = dev.device_id;
    app.db(move |c| devices::revoke(c, &id, at, None, RevokeReason::User));
    // Wrong AuthKey first: no hint that the device is revoked.
    let ch = challenge(&app, acct.account_id, dev.device_id, "login").await;
    let mut b = login_body(&acct, &dev, ch, None);
    b["auth_key"] = json!(b64(&[3; 32]));
    post_login(&app, &b)
        .await
        .assert_error(401, "invalid_credentials");
    // Right AuthKey: device_revoked with reason and time.
    let ch = challenge(&app, acct.account_id, dev.device_id, "login").await;
    let r = post_login(&app, &login_body(&acct, &dev, ch, None)).await;
    r.assert_error(401, "device_revoked");
    assert_eq!(r.json()["error"]["details"]["reason"], "user");
    assert_eq!(r.json()["error"]["details"]["at"], at);
}

#[tokio::test]
async fn login_blocked_after_five_failures_per_node() {
    let app = TestApp::new().await;
    let (acct, dev, _s) = app.seed_account_with_device("alex");
    for _ in 0..5 {
        let ch = challenge(&app, acct.account_id, dev.device_id, "login").await;
        let mut b = login_body(&acct, &dev, ch, None);
        b["auth_key"] = json!(b64(&[3; 32]));
        post_login(&app, &b)
            .await
            .assert_error(401, "invalid_credentials");
    }
    let ch = challenge(&app, acct.account_id, dev.device_id, "login").await;
    post_login(&app, &login_body(&acct, &dev, ch, None))
        .await
        .assert_error(429, "rate_limited");
    // The blocked attempt did not burn its challenge (rate limit is checked first).
    let ch2 = ch;
    assert!(
        app.db(move |c| pvault_server::db::challenges::get(c, &ch2))
            .unwrap()
            .used_at
            .is_none()
    );
    // Another node is not blocked (CR-18): the owner's laptop still signs in.
    let r = challenge_from(&app, acct.account_id, dev.device_id, "login", &LAPTOP).await;
    let ch: [u8; 32] = arr(&r.json()["challenge"]);
    app.req(Method::POST, "/v1/auth/login")
        .from(&LAPTOP)
        .json(&login_body(&acct, &dev, ch, None))
        .send()
        .await
        .assert_status(200);
}

#[tokio::test]
async fn extension_login_ignores_boot_marker() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let ext = TestDevice::new(Platform::Extension);
    app.seed_device(&acct, &ext);
    let s = api_login(&app, &acct, &ext, Some([1; 16])).await;
    assert_eq!(s.kind, SessionKind::Mp);
    assert_eq!(device_row(&app, ext.device_id).boot_marker, None);
}

#[tokio::test]
async fn web_login_needs_a_satisfied_ceremony_every_time() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    signup_webauthn_support::seed_key(
        &app,
        acct.account_id,
        &signup_webauthn_support::Key::new(),
        "k1",
    );
    let web = TestDevice::new(Platform::Web);
    app.seed_device(&acct, &web);

    // The challenge comes with a `login` ceremony bound to it.
    let r = challenge_from(&app, acct.account_id, web.device_id, "login", &PHONE).await;
    r.assert_status(200);
    let v = r.json();
    let ch: [u8; 32] = arr(&v["challenge"]);
    let cer = &v["ceremony"];
    assert_eq!(cer["kind"], "login");
    let cid: [u8; 16] = arr(&cer["ceremony_id"]);
    assert_eq!(
        cer["handoff_url"],
        format!("{WEB_ORIGIN}/ceremony#id={}", b64(&cid))
    );
    let row = app.db(move |c| ceremonies::get(c, &cid)).unwrap();
    assert_eq!(row.kind, CeremonyKind::Login);
    assert_eq!(row.bound_challenge, Some(ch));
    assert_eq!(row.device_id, Some(web.device_id));
    assert_eq!(row.account_id, Some(acct.account_id));
    assert!(!row.authenticated, "created before the AuthKey (CR-18)");
    assert_eq!(row.expires_at, app.now() + ceremonies::CEREMONY_TTL_MS);

    // Without the ceremony, and with an unsatisfied one → webauthn_required.
    post_login(&app, &login_body(&acct, &web, ch, None))
        .await
        .assert_error(403, "webauthn_required");
    let r = challenge_from(&app, acct.account_id, web.device_id, "login", &PHONE).await;
    let ch: [u8; 32] = arr(&r.json()["challenge"]);
    let cid: [u8; 16] = arr(&r.json()["ceremony"]["ceremony_id"]);
    let mut b = login_body(&acct, &web, ch, None);
    b["ceremony_id"] = json!(b64(&cid));
    post_login(&app, &b)
        .await
        .assert_error(403, "webauthn_required");

    // A satisfied ceremony bound to a *different* challenge doesn't count.
    let r1 = challenge_from(&app, acct.account_id, web.device_id, "login", &PHONE).await;
    let cid1: [u8; 16] = arr(&r1.json()["ceremony"]["ceremony_id"]);
    satisfy(&app, cid1);
    let r2 = challenge_from(&app, acct.account_id, web.device_id, "login", &PHONE).await;
    let ch2: [u8; 32] = arr(&r2.json()["challenge"]);
    let mut b = login_body(&acct, &web, ch2, None);
    b["ceremony_id"] = json!(b64(&cid1));
    post_login(&app, &b)
        .await
        .assert_error(403, "webauthn_required");

    // The real flow: challenge → ceremony satisfied → login → web session (cookie only).
    let r = challenge_from(&app, acct.account_id, web.device_id, "login", &PHONE).await;
    let ch: [u8; 32] = arr(&r.json()["challenge"]);
    let cid: [u8; 16] = arr(&r.json()["ceremony"]["ceremony_id"]);
    satisfy(&app, cid);
    let mut b = login_body(&acct, &web, ch, Some([1; 16]));
    b["ceremony_id"] = json!(b64(&cid));
    let s = session_of(&post_login(&app, &b).await);
    assert_eq!(s.kind, SessionKind::Web);
    let row = app.db(move |c| ceremonies::get(c, &cid)).unwrap();
    assert!(row.consumed_at.is_some());
    assert_eq!(device_row(&app, web.device_id).boot_marker, None);
    let sid = s.session_id;
    let srow = app.db(move |c| sessions::get(c, &sid)).unwrap();
    assert_eq!(srow.absolute_expires_at, app.now() + 12 * 3600 * 1000);
    let r = app.req(Method::GET, "/v1/session").session(&s).send().await;
    r.assert_status(200);
    assert_eq!(r.json()["role"], "web");
    // The same ceremony can't be spent twice.
    let r = challenge_from(&app, acct.account_id, web.device_id, "login", &PHONE).await;
    let ch: [u8; 32] = arr(&r.json()["challenge"]);
    let mut b = login_body(&acct, &web, ch, None);
    b["ceremony_id"] = json!(b64(&cid));
    post_login(&app, &b)
        .await
        .assert_error(403, "webauthn_required");
}

#[tokio::test]
async fn no_ceremony_for_revoked_or_non_web_devices() {
    let app = TestApp::new().await;
    let (acct, dev, _s) = app.seed_account_with_device("alex");
    let web = TestDevice::new(Platform::Web);
    app.seed_device(&acct, &web);
    let id = web.device_id;
    let now = app.now();
    app.db(move |c| devices::revoke(c, &id, now, None, RevokeReason::User));
    for d in [web.device_id, dev.device_id] {
        let r = challenge_from(&app, acct.account_id, d, "login", &PHONE).await;
        assert!(r.json().get("ceremony").is_none());
    }
    // Only `login` gets one.
    let web2 = TestDevice::new(Platform::Web);
    app.seed_device(&acct, &web2);
    let r = challenge_from(&app, acct.account_id, web2.device_id, "refresh", &PHONE).await;
    assert!(r.json().get("ceremony").is_none());
}

// --- row 9: unlock ----------------------------------------------------------------------------------

fn unlock_body(
    account: AccountId,
    device: DeviceId,
    ch: [u8; 32],
    sig: [u8; 64],
    marker: [u8; 16],
) -> Value {
    json!({
        "account_id": account.to_b64url(), "device_id": device.to_b64url(),
        "challenge": b64(&ch), "device_sig": b64(&sig), "boot_marker": b64(&marker),
    })
}

async fn try_unlock(
    app: &TestApp,
    acct: &TestAccount,
    dev: &TestDevice,
    marker: [u8; 16],
) -> TestResponse {
    let ch = challenge(app, acct.account_id, dev.device_id, "unlock").await;
    let sig = dev.sign_login(Purpose::Unlock, ch, acct.account_id, None);
    app.req(Method::POST, "/v1/auth/unlock")
        .json(&unlock_body(
            acct.account_id,
            dev.device_id,
            ch,
            sig,
            marker,
        ))
        .send()
        .await
}

#[tokio::test]
async fn quick_unlock() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let phone = TestDevice::new(Platform::Android);
    app.seed_device(&acct, &phone);
    let marker = [0x11; 16];
    let _mp = api_login(&app, &acct, &phone, Some(marker)).await;
    let login_at = app.now();

    app.advance(DAY);
    let r = try_unlock(&app, &acct, &phone, marker).await;
    let s = session_of(&r);
    assert_eq!(s.kind, SessionKind::Unlock);
    let sid = s.session_id;
    let row = app.db(move |c| sessions::get(c, &sid)).unwrap();
    assert_eq!(
        row.absolute_expires_at,
        login_at + DEFAULT_MP_MAX_AGE_S * 1000,
        "unlock sessions end at last_mp_login_at + mp_max_age_s"
    );
    // last_mp_login_at is not moved by an unlock.
    assert_eq!(
        device_row(&app, phone.device_id).last_mp_login_at,
        Some(login_at)
    );
    assert_eq!(audit_events(&app).last().unwrap().0, "unlock");

    // Reboot → restart.
    let r = try_unlock(&app, &acct, &phone, [0x12; 16]).await;
    r.assert_error(401, "mp_required");
    assert_eq!(r.json()["error"]["details"]["reason"], "restart");
    let ev = audit_events(&app);
    assert_eq!(ev.last().unwrap().0, "unlock_refused");
    assert_eq!(ev.last().unwrap().2["reason"], "restart");

    // Exactly mp_max_age_s after the MP login: still fine; one ms later: mp_age.
    app.clock.set(login_at + DEFAULT_MP_MAX_AGE_S * 1000);
    session_of(&try_unlock(&app, &acct, &phone, marker).await);
    app.advance(1);
    let r = try_unlock(&app, &acct, &phone, marker).await;
    r.assert_error(401, "mp_required");
    assert_eq!(r.json()["error"]["details"]["reason"], "mp_age");

    // A fresh MP login, then an MP change elsewhere → mp_changed.
    let _ = api_login(&app, &acct, &phone, Some(marker)).await;
    session_of(&try_unlock(&app, &acct, &phone, marker).await);
    let (a, keep) = (acct.account_id, DeviceId::from_bytes([0; 16]));
    app.db(move |c| devices::clear_mp_login_except(c, &a, &keep));
    let r = try_unlock(&app, &acct, &phone, marker).await;
    assert_eq!(r.json()["error"]["details"]["reason"], "mp_changed");
}

#[tokio::test]
async fn quick_unlock_needs_a_stored_boot_marker() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let phone = TestDevice::new(Platform::Ios);
    app.seed_device(&acct, &phone);
    let _ = api_login(&app, &acct, &phone, None).await;
    let r = try_unlock(&app, &acct, &phone, [0; 16]).await;
    r.assert_error(401, "mp_required");
    assert_eq!(r.json()["error"]["details"]["reason"], "restart");
}

#[tokio::test]
async fn quick_unlock_refusals() {
    let app = TestApp::new().await;
    let (acct, linux, _s) = app.seed_account_with_device("alex");
    let marker = [0x11; 16];

    // Linux without a quick-unlock path → not_supported.
    let _ = api_login(&app, &acct, &linux, Some(marker)).await;
    let r = try_unlock(&app, &acct, &linux, marker).await;
    r.assert_error(401, "mp_required");
    assert_eq!(r.json()["error"]["details"]["reason"], "not_supported");

    // Extension / web: not a native client → native_app_required (after the signature).
    for p in [Platform::Extension, Platform::Web] {
        let d = TestDevice::new(p);
        app.seed_device(&acct, &d);
        let r = try_unlock(&app, &acct, &d, marker).await;
        r.assert_error(403, "native_app_required");
        assert_eq!(r.json()["error"]["details"]["role"], p.role().as_str());
    }

    let phone = TestDevice::new(Platform::Android);
    app.seed_device(&acct, &phone);
    let _ = api_login(&app, &acct, &phone, Some(marker)).await;

    // Bad signature, unknown device, replay, wrong purpose: all signature_invalid / already_processed,
    // revealing nothing about the device's state.
    let ch = challenge(&app, acct.account_id, phone.device_id, "unlock").await;
    let sig = linux.sign_login(Purpose::Unlock, ch, acct.account_id, None);
    let unlock = |b: Value| app.req(Method::POST, "/v1/auth/unlock").json(&b).send();
    unlock(unlock_body(
        acct.account_id,
        phone.device_id,
        ch,
        sig,
        marker,
    ))
    .await
    .assert_error(401, "signature_invalid");
    assert_eq!(
        rate_failures(&app, keys::device_sig(&phone.device_id, PHONE.stable_id)),
        1
    );
    unlock(unlock_body(
        acct.account_id,
        phone.device_id,
        ch,
        sig,
        marker,
    ))
    .await
    .assert_error(409, "already_processed");
    let ghost = TestDevice::new(Platform::Android);
    let ch = challenge(&app, acct.account_id, ghost.device_id, "unlock").await;
    let sig = ghost.sign_login(Purpose::Unlock, ch, acct.account_id, None);
    unlock(unlock_body(
        acct.account_id,
        ghost.device_id,
        ch,
        sig,
        marker,
    ))
    .await
    .assert_error(401, "signature_invalid");
    let ch = challenge(&app, acct.account_id, phone.device_id, "login").await;
    let sig = phone.sign_login(Purpose::Unlock, ch, acct.account_id, None);
    unlock(unlock_body(
        acct.account_id,
        phone.device_id,
        ch,
        sig,
        marker,
    ))
    .await
    .assert_error(401, "signature_invalid");
    // A login-purpose signature over an unlock challenge doesn't verify either.
    let ch = challenge(&app, acct.account_id, phone.device_id, "unlock").await;
    let mut msg = DeviceLoginMessage::new(
        SignAlg::Ed25519,
        Purpose::Unlock,
        ch,
        acct.account_id,
        phone.device_id,
        None,
    )
    .unwrap()
    .encode();
    msg["pvault/v1/device-login\0".len() + 1] = Purpose::Login.code();
    let sig = phone.seed.sign(&msg);
    unlock(unlock_body(
        acct.account_id,
        phone.device_id,
        ch,
        sig,
        marker,
    ))
    .await
    .assert_error(401, "signature_invalid");

    // Account in needs_security_keys → forbidden; revoked → device_revoked.
    let a = acct.account_id;
    app.db(move |c| pvault_server::db::accounts::set_state(c, &a, AccountState::NeedsSecurityKeys));
    try_unlock(&app, &acct, &phone, marker)
        .await
        .assert_error(403, "forbidden");
    app.db(move |c| pvault_server::db::accounts::set_state(c, &a, AccountState::Active));
    let (id, now) = (phone.device_id, app.now());
    app.db(move |c| devices::revoke(c, &id, now, None, RevokeReason::User));
    try_unlock(&app, &acct, &phone, marker)
        .await
        .assert_error(401, "device_revoked");
}

#[tokio::test]
async fn quick_unlock_p256_device() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let ios = P256Device::new();
    ios.seed(&app, &acct);
    let ch = challenge(&app, acct.account_id, ios.device_id, "unlock").await;
    let r = app
        .req(Method::POST, "/v1/auth/unlock")
        .json(&unlock_body(
            acct.account_id,
            ios.device_id,
            ch,
            ios.sign_unlock(ch, acct.account_id),
            [5; 16],
        ))
        .send()
        .await;
    assert_eq!(session_of(&r).kind, SessionKind::Unlock);

    // High-S form of a valid signature is refused (crypto §8.1).
    let ch = challenge(&app, acct.account_id, ios.device_id, "unlock").await;
    let low = ios.sign_unlock(ch, acct.account_id);
    let sig = p256::ecdsa::Signature::from_slice(&low).unwrap();
    let high = p256::ecdsa::Signature::from_scalars(sig.r(), -*sig.s()).unwrap();
    app.req(Method::POST, "/v1/auth/unlock")
        .json(&unlock_body(
            acct.account_id,
            ios.device_id,
            ch,
            high.to_bytes().into(),
            [5; 16],
        ))
        .send()
        .await
        .assert_error(401, "signature_invalid");
}

// --- rows 12–14: session ------------------------------------------------------------------------------

fn refresh_body(dev: &TestDevice, acct: &TestAccount, ch: [u8; 32]) -> Value {
    let sig = dev.sign_login(Purpose::Refresh, ch, acct.account_id, None);
    json!({ "challenge": b64(&ch), "device_sig": b64(&sig) })
}

#[tokio::test]
async fn refresh_and_end() {
    let app = TestApp::new().await;
    let (acct, dev, _) = app.seed_account_with_device("alex");
    let s = api_login(&app, &acct, &dev, None).await;

    // The 5-min TTL passed: plain requests are refused (refreshable), refresh is accepted.
    app.advance(6 * MIN);
    let r = app.req(Method::GET, "/v1/session").session(&s).send().await;
    r.assert_error(401, "session_expired");
    assert_eq!(r.json()["error"]["details"]["refreshable"], true);
    let body = refresh_body(&dev, &acct, s.next_challenge);
    let r = app
        .req(Method::POST, "/v1/session/refresh")
        .session(&s)
        .json(&body)
        .send()
        .await;
    let s2 = session_of(&r);
    assert_eq!(s2.session_id, s.session_id);
    assert_ne!(s2.token, s.token);
    // Old token dead, new token works.
    app.req(Method::GET, "/v1/session")
        .session(&s)
        .send()
        .await
        .assert_error(401, "unauthenticated");
    app.req(Method::GET, "/v1/session")
        .session(&s2)
        .send()
        .await
        .assert_status(200);
    // A retry of the processed refresh (with the new token) → 409 already_processed.
    app.req(Method::POST, "/v1/session/refresh")
        .session(&s2)
        .json(&body)
        .send()
        .await
        .assert_error(409, "already_processed");
    // Bad signature → signature_invalid.
    let mut bad = refresh_body(&dev, &acct, s2.next_challenge);
    bad["device_sig"] = json!(b64(&[0; 64]));
    app.req(Method::POST, "/v1/session/refresh")
        .session(&s2)
        .json(&bad)
        .send()
        .await
        .assert_error(401, "signature_invalid");
    // A login challenge isn't a refresh challenge.
    let ch = challenge(&app, acct.account_id, dev.device_id, "login").await;
    app.req(Method::POST, "/v1/session/refresh")
        .session(&s2)
        .json(&refresh_body(&dev, &acct, ch))
        .send()
        .await
        .assert_error(401, "signature_invalid");
    // The `auth/challenge {purpose: refresh}` fallback works.
    let ch = challenge(&app, acct.account_id, dev.device_id, "refresh").await;
    let s3 = session_of(
        &app.req(Method::POST, "/v1/session/refresh")
            .session(&s2)
            .json(&refresh_body(&dev, &acct, ch))
            .send()
            .await,
    );

    // End: bad reason → 400; lock → 204, then the token is ended.
    app.req(Method::POST, "/v1/session/end")
        .session(&s3)
        .json(&json!({ "reason": "revoked" }))
        .send()
        .await
        .assert_error(400, "bad_request");
    app.req(Method::POST, "/v1/session/end")
        .session(&s3)
        .json(&json!({ "reason": "lock" }))
        .send()
        .await
        .assert_status(204);
    let r = app
        .req(Method::GET, "/v1/session")
        .session(&s3)
        .send()
        .await;
    r.assert_error(401, "session_ended");
    assert_eq!(r.json()["error"]["details"]["reason"], "lock");
    // Refresh can't revive an ended session.
    app.req(Method::POST, "/v1/session/refresh")
        .session(&s3)
        .json(&refresh_body(&dev, &acct, s3.next_challenge))
        .send()
        .await
        .assert_error(401, "session_ended");
}

#[tokio::test]
async fn web_session_refresh_sets_the_cookie() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let web = TestDevice::new(Platform::Web);
    app.seed_device(&acct, &web);
    let s = app.login(&acct, &web, SessionKind::Web, &PHONE);
    let r = app
        .req(Method::POST, "/v1/session/refresh")
        .session(&s)
        .json(&refresh_body(&web, &acct, s.next_challenge))
        .send()
        .await;
    let s2 = session_of(&r);
    assert_eq!(s2.kind, SessionKind::Web);
    // Bearer for a web session is refused; logout ends it.
    app.req(Method::GET, "/v1/session")
        .bearer(&s2.token)
        .send()
        .await
        .assert_error(401, "unauthenticated");
    app.req(Method::POST, "/v1/session/end")
        .session(&s2)
        .json(&json!({ "reason": "logout" }))
        .send()
        .await
        .assert_status(204);
}

#[tokio::test]
async fn session_routes_in_restricted_states() {
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("alex");
    let a = acct.account_id;
    app.db(move |c| pvault_server::db::accounts::set_state(c, &a, AccountState::NeedsSecurityKeys));
    // S*: GET /v1/session and refresh still work in needs_security_keys.
    let r = app.req(Method::GET, "/v1/session").session(&s).send().await;
    r.assert_status(200);
    assert_eq!(r.json()["account_state"], "needs_security_keys");
    let s2 = session_of(
        &app.req(Method::POST, "/v1/session/refresh")
            .session(&s)
            .json(&refresh_body(&dev, &acct, s.next_challenge))
            .send()
            .await,
    );
    assert_eq!(
        s2.kind,
        SessionKind::Mp,
        "refresh keeps the kind; state is reported"
    );
    // Orchestrator decision (api.md §4.7): the device list and the own-device sign-out (D54, no
    // step-up) are allowed; step-ups, renames and revoking another device are not.
    app.req(Method::GET, "/v1/devices")
        .session(&s2)
        .send()
        .await
        .assert_status(200);
    let r = stepup_begin(&app, &s2, json!({ "purpose": "policy" })).await;
    r.assert_error(403, "forbidden");
    assert_eq!(
        r.json()["error"]["details"]["reason"],
        "needs_security_keys"
    );
    let other = TestDevice::new(Platform::Ios);
    app.seed_device(&acct, &other);
    let r = revoke_req(&app, &s2, &dev, &acct, other.device_id, b"{}").await;
    r.assert_error(403, "forbidden");
    assert_eq!(
        r.json()["error"]["details"]["reason"],
        "needs_security_keys"
    );
    app.req(
        Method::PATCH,
        &format!("/v1/devices/{}", dev.device_id.to_b64url()),
    )
    .session(&s2)
    .json(&json!({ "name": "x" }))
    .send()
    .await
    .assert_error(403, "forbidden");
    revoke_req(&app, &s2, &dev, &acct, dev.device_id, b"{}")
        .await
        .assert_status(204);
    assert!(device_row(&app, dev.device_id).revoked_at.is_some());
}

// --- row 15: step-up begin --------------------------------------------------------------------------

async fn stepup_begin(app: &TestApp, s: &TestSession, body: Value) -> TestResponse {
    app.req(Method::POST, "/v1/stepup/begin")
        .session(s)
        .json(&body)
        .send()
        .await
}

#[tokio::test]
async fn stepup_begin_creates_a_bound_ceremony() {
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("alex");
    signup_webauthn_support::seed_key(
        &app,
        acct.account_id,
        &signup_webauthn_support::Key::new(),
        "k1",
    );
    let other = TestDevice::new(Platform::Ios);
    app.seed_device(&acct, &other);

    let r = stepup_begin(
        &app,
        &s,
        json!({ "purpose": "revoke", "target": other.device_id.to_b64url() }),
    )
    .await;
    r.assert_status(200);
    let c = &r.json()["ceremony"];
    assert_eq!(c["kind"], "stepup");
    assert!(c.get("options").is_some());
    let cid: [u8; 16] = arr(&c["ceremony_id"]);
    let row = app.db(move |c| ceremonies::get(c, &cid)).unwrap();
    assert_eq!(row.kind, CeremonyKind::Stepup);
    assert_eq!(row.purpose.as_deref(), Some("revoke"));
    assert_eq!(row.stepup_target, Some(other.device_id.as_bytes().to_vec()));
    assert_eq!(row.session_id, Some(s.session_id));
    assert_eq!(row.device_id, Some(dev.device_id));
    assert_eq!(row.account_id, Some(acct.account_id));
    assert!(row.authenticated);
    assert!(row.satisfied_at.is_none());

    // key_remove: exclude_credential_id alone is copied to the target.
    let r = stepup_begin(
        &app,
        &s,
        json!({ "purpose": "key_remove", "exclude_credential_id": b64(&[9; 40]) }),
    )
    .await;
    let cid: [u8; 16] = arr(&r.json()["ceremony"]["ceremony_id"]);
    let row = app.db(move |c| ceremonies::get(c, &cid)).unwrap();
    assert_eq!(row.stepup_target, Some(vec![9; 40]));
    assert_eq!(row.exclude_credential, Some(vec![9; 40]));

    // Target rules (§4.9): required for revoke, absent for policy; wrong length; unknown purpose.
    for bad in [
        json!({ "purpose": "revoke" }),
        json!({ "purpose": "revoke", "target": b64(&[1; 15]) }),
        json!({ "purpose": "policy", "target": dev.device_id.to_b64url() }),
        json!({ "purpose": "policy", "exclude_credential_id": b64(&[1]) }),
        json!({ "purpose": "key_remove", "target": b64(&[1]), "exclude_credential_id": b64(&[2]) }),
        json!({ "purpose": "launch" }),
        json!({ "purpose": "policy", "extra": true }),
    ] {
        stepup_begin(&app, &s, bad)
            .await
            .assert_error(400, "bad_request");
    }
    stepup_begin(&app, &s, json!({ "purpose": "policy" }))
        .await
        .assert_status(200);
}

#[tokio::test]
async fn stepup_begin_roles_and_kinds() {
    let app = TestApp::new().await;
    let (acct, dev, _s) = app.seed_account_with_device("alex");
    signup_webauthn_support::seed_key(
        &app,
        acct.account_id,
        &signup_webauthn_support::Key::new(),
        "k1",
    );
    let rid = b64(&[4; 16]);
    for p in [Platform::Extension, Platform::Web] {
        let d = TestDevice::new(p);
        app.seed_device(&acct, &d);
        let kind = if p == Platform::Web {
            SessionKind::Web
        } else {
            SessionKind::Mp
        };
        let s = app.login(&acct, &d, kind, &PHONE);
        let r = stepup_begin(
            &app,
            &s,
            json!({ "purpose": "revoke", "target": dev.device_id.to_b64url() }),
        )
        .await;
        r.assert_error(403, "native_app_required");
        assert_eq!(r.json()["error"]["details"]["role"], p.role().as_str());
        stepup_begin(&app, &s, json!({ "purpose": "kit_regen" }))
            .await
            .assert_error(403, "native_app_required");
        // recover_cancel: any enrolled client (D34).
        stepup_begin(
            &app,
            &s,
            json!({ "purpose": "recover_cancel", "target": rid }),
        )
        .await
        .assert_status(200);
    }
    // mp_change and restore need an `mp` session; an unlock session gets 403 forbidden.
    let u = app.login(&acct, &dev, SessionKind::Unlock, &PHONE);
    for p in ["mp_change", "restore"] {
        let r = stepup_begin(&app, &u, json!({ "purpose": p })).await;
        r.assert_error(403, "forbidden");
        assert_eq!(r.json()["error"]["details"]["reason"], "session_kind");
    }
    stepup_begin(&app, &u, json!({ "purpose": "policy" }))
        .await
        .assert_status(200);
    // No session → 401.
    app.req(Method::POST, "/v1/stepup/begin")
        .json(&json!({ "purpose": "policy" }))
        .send()
        .await
        .assert_error(401, "unauthenticated");
}

// --- rows 16–18: devices ------------------------------------------------------------------------------

#[tokio::test]
async fn device_list_and_rename() {
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("alex");
    let ext = TestDevice::new(Platform::Extension);
    app.seed_device(&acct, &ext);
    let (other_acct, other_dev, _) = app.seed_account_with_device("bob");
    let _ = other_acct;

    let r = app.req(Method::GET, "/v1/devices").session(&s).send().await;
    r.assert_status(200);
    let list = r.json();
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 2);
    let me = list
        .iter()
        .find(|d| d["device_id"] == dev.device_id.to_b64url())
        .unwrap();
    assert_eq!(me["current"], true);
    assert_eq!(me["platform"], "linux");
    for k in [
        "name",
        "enrolled_at",
        "last_seen_at",
        "last_seen_node",
        "last_mp_login_at",
        "quick_unlock",
        "revoked_at",
        "revoke_reason",
    ] {
        assert!(me.get(k).is_some(), "{k}");
    }
    assert!(
        list.iter()
            .all(|d| d["device_id"] != other_dev.device_id.to_b64url())
    );

    // Extension: native apps only.
    let es = app.login(&acct, &ext, SessionKind::Mp, &PHONE);
    let r = app
        .req(Method::GET, "/v1/devices")
        .session(&es)
        .send()
        .await;
    r.assert_error(403, "native_app_required");
    assert_eq!(r.json()["error"]["details"]["role"], "extension");

    // Rename.
    let path = format!("/v1/devices/{}", ext.device_id.to_b64url());
    let r = app
        .req(Method::PATCH, &path)
        .session(&s)
        .json(&json!({ "name": "  Firefox on the desktop  " }))
        .send()
        .await;
    r.assert_status(200);
    assert_eq!(r.json()["name"], "Firefox on the desktop");
    assert_eq!(r.json()["current"], false);
    assert_eq!(
        device_row(&app, ext.device_id).name,
        "Firefox on the desktop"
    );
    assert_eq!(audit_events(&app).last().unwrap().0, "device_renamed");
    for bad in ["", "   ", "a\nb", &"n".repeat(65)] {
        app.req(Method::PATCH, &path)
            .session(&s)
            .json(&json!({ "name": bad }))
            .send()
            .await
            .assert_error(400, "bad_request");
    }
    // Another account's device → 404; a bad id → 400; the extension can't rename.
    app.req(
        Method::PATCH,
        &format!("/v1/devices/{}", other_dev.device_id.to_b64url()),
    )
    .session(&s)
    .json(&json!({ "name": "x" }))
    .send()
    .await
    .assert_error(404, "not_found");
    app.req(Method::PATCH, "/v1/devices/zzz")
        .session(&s)
        .json(&json!({ "name": "x" }))
        .send()
        .await
        .assert_error(400, "bad_request");
    app.req(Method::PATCH, &path)
        .session(&es)
        .json(&json!({ "name": "x" }))
        .send()
        .await
        .assert_error(403, "native_app_required");
    // Optional idempotency key: a replay gets the stored response.
    let k = idem_key();
    for _ in 0..2 {
        app.req(Method::PATCH, &path)
            .session(&s)
            .idem(&k)
            .json(&json!({ "name": "Chrome" }))
            .send()
            .await
            .assert_status(200);
    }
}

async fn revoke_req(
    app: &TestApp,
    s: &TestSession,
    signer: &TestDevice,
    acct: &TestAccount,
    target: DeviceId,
    body: &[u8],
) -> TestResponse {
    app.req(
        Method::POST,
        &format!("/v1/devices/{}/revoke", target.to_b64url()),
    )
    .session(s)
    .idem(&idem_key())
    .header("content-type", "application/json")
    .body(body.to_vec())
    .device_op(
        signer,
        acct.account_id,
        OpCode::RevokeDevice,
        OpTarget::Device(target),
    )
    .send()
    .await
}

#[tokio::test]
async fn revoke_own_device_needs_no_stepup() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let ext = TestDevice::new(Platform::Extension);
    app.seed_device(&acct, &ext);
    let s = app.login(&acct, &ext, SessionKind::Mp, &PHONE);
    let s_other_node = app.login(&acct, &ext, SessionKind::Mp, &LAPTOP);

    revoke_req(&app, &s, &ext, &acct, ext.device_id, b"")
        .await
        .assert_status(204);
    let d = device_row(&app, ext.device_id);
    assert_eq!(d.revoke_reason, Some(RevokeReason::SelfRevoke));
    assert_eq!(d.revoked_by, Some(ext.device_id));
    // Every session of the device ended, including this one.
    let r = app.req(Method::GET, "/v1/session").session(&s).send().await;
    r.assert_error(401, "device_revoked");
    assert_eq!(r.json()["error"]["details"]["reason"], "self");
    let sid = s_other_node.session_id;
    let row = app.db(move |c| sessions::get(c, &sid)).unwrap();
    assert_eq!(row.end_reason, Some(EndReason::Revoked));
    // Event, audit, push.
    let a = acct.account_id;
    let ev = app.db(move |c| events::list_after(c, &a, 0, 10));
    assert_eq!(ev.last().unwrap().kind, "device_revoked");
    let det: Value = serde_json::from_str(&ev.last().unwrap().detail).unwrap();
    assert_eq!(det["reason"], "self");
    assert_eq!(audit_events(&app).last().unwrap().0, "device_revoked");
    let p = app.db(|c| push::pending(c, 10));
    assert!(
        p.last()
            .unwrap()
            .message
            .contains("Signed out: extension device (extension)."),
        "{p:?}"
    );
}

#[tokio::test]
async fn revoke_other_device_needs_a_matching_stepup() {
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("alex");
    signup_webauthn_support::seed_key(
        &app,
        acct.account_id,
        &signup_webauthn_support::Key::new(),
        "k1",
    );
    let lost = TestDevice::new(Platform::Ios);
    app.seed_device(&acct, &lost);
    let spare = TestDevice::new(Platform::Android);
    app.seed_device(&acct, &spare);
    let lost_session = app.login(&acct, &lost, SessionKind::Mp, &LAPTOP);
    // A pending ceremony bound to the lost device (a step-up it started).
    let lost_ceremony = {
        let r = app
            .req(Method::POST, "/v1/stepup/begin")
            .from(&LAPTOP)
            .session(&lost_session)
            .json(&json!({ "purpose": "policy" }))
            .send()
            .await;
        arr::<16>(&r.json()["ceremony"]["ceremony_id"])
    };

    // No step-up → 403 stepup_required (purpose revoke).
    let r = revoke_req(&app, &s, &dev, &acct, lost.device_id, b"{}").await;
    r.assert_error(403, "stepup_required");
    assert_eq!(r.json()["error"]["details"]["purpose"], "revoke");
    // A step-up for another target doesn't count.
    app.grant_stepup(
        &s,
        pvault_core::device::StepUpPurpose::Revoke,
        Some(spare.device_id.as_bytes().to_vec()),
    );
    revoke_req(&app, &s, &dev, &acct, lost.device_id, b"{}")
        .await
        .assert_error(403, "stepup_required");
    // Neither does one made by another session.
    let s2 = app.login(&acct, &dev, SessionKind::Mp, &PHONE);
    app.grant_stepup(
        &s2,
        pvault_core::device::StepUpPurpose::Revoke,
        Some(lost.device_id.as_bytes().to_vec()),
    );
    revoke_req(&app, &s, &dev, &acct, lost.device_id, b"{}")
        .await
        .assert_error(403, "stepup_required");
    // An expired one neither.
    app.grant_stepup(
        &s,
        pvault_core::device::StepUpPurpose::Revoke,
        Some(lost.device_id.as_bytes().to_vec()),
    );
    app.advance(5 * MIN + 1);
    let s = {
        // Keep the session alive across the TTL (refresh as a client would).
        let r = app
            .req(Method::POST, "/v1/session/refresh")
            .session(&s)
            .json(&refresh_body(&dev, &acct, s.next_challenge))
            .send()
            .await;
        session_of(&r)
    };
    revoke_req(&app, &s, &dev, &acct, lost.device_id, b"{}")
        .await
        .assert_error(403, "stepup_required");

    // The real flow: stepup/begin → ceremony satisfied (signup_webauthn's job) → revoke.
    let r = stepup_begin(
        &app,
        &s,
        json!({ "purpose": "revoke", "target": lost.device_id.to_b64url() }),
    )
    .await;
    let cid: [u8; 16] = arr(&r.json()["ceremony"]["ceremony_id"]);
    satisfy(&app, cid);
    let (sid, now) = (s.session_id, app.now());
    app.db(move |c| {
        let row = ceremonies::get(c, &cid)?.unwrap();
        stepup::record(
            c,
            &sid,
            pvault_core::device::StepUpPurpose::from_name(row.purpose.as_deref().unwrap()).unwrap(),
            row.stepup_target.as_deref(),
            row.satisfied_credential.as_deref().unwrap(),
            now,
        )
    });
    let body = br#"{"reason":"lost on the tram"}"#;
    revoke_req(&app, &s, &dev, &acct, lost.device_id, body)
        .await
        .assert_status(204);

    let d = device_row(&app, lost.device_id);
    assert_eq!(d.revoke_reason, Some(RevokeReason::User));
    assert_eq!(d.revoked_by, Some(dev.device_id));
    // Its sessions are dead (device_revoked), its ceremonies dropped, the step-up consumed.
    app.req(Method::GET, "/v1/session")
        .from(&LAPTOP)
        .session(&lost_session)
        .send()
        .await
        .assert_error(401, "device_revoked");
    assert!(
        app.db(move |c| ceremonies::get(c, &lost_ceremony))
            .is_none()
    );
    let sid = s.session_id;
    assert!(app.db(move |c| stepup::current(c, &sid)).is_none());
    let a = acct.account_id;
    let ev = app.db(move |c| events::list_after(c, &a, 0, 10));
    let det: Value = serde_json::from_str(&ev.last().unwrap().detail).unwrap();
    assert_eq!(det["device_id"], lost.device_id.to_b64url());
    assert_eq!(det["reason"], "user");
    let au = audit_events(&app);
    let last = au.last().unwrap();
    assert_eq!(last.0, "device_revoked");
    assert_eq!(last.2["note"], "lost on the tram");
    let p = app.db(|c| push::pending(c, 10));
    assert!(
        p.last()
            .unwrap()
            .message
            .contains("Removed: ios device (ios).\nDevice: linux device\nFrom: iphone"),
        "{p:?}"
    );
    // The caller is unaffected.
    app.req(Method::GET, "/v1/session")
        .session(&s)
        .send()
        .await
        .assert_status(200);

    // Revoking it again is a no-op 204 (with a fresh step-up).
    app.grant_stepup(
        &s,
        pvault_core::device::StepUpPurpose::Revoke,
        Some(lost.device_id.as_bytes().to_vec()),
    );
    revoke_req(&app, &s, &dev, &acct, lost.device_id, b"{}")
        .await
        .assert_status(204);
    assert_eq!(
        app.db(move |c| events::list_after(c, &a, 0, 10)).len(),
        ev.len()
    );
}

#[tokio::test]
async fn revoke_refusals() {
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("alex");
    let ext = TestDevice::new(Platform::Extension);
    app.seed_device(&acct, &ext);
    let es = app.login(&acct, &ext, SessionKind::Mp, &PHONE);
    let (_m, bob_dev, _ms) = app.seed_account_with_device("bob");

    // Extension revoking another device → 403 native_app_required, before the device-op check
    // (its challenge is left unused).
    let ch = app.challenge(acct.account_id, ext.device_id, Purpose::Op);
    let sig = ext.sign_op(
        OpCode::RevokeDevice,
        ch,
        acct.account_id,
        OpTarget::Device(dev.device_id),
        b"",
    );
    app.req(
        Method::POST,
        &format!("/v1/devices/{}/revoke", dev.device_id.to_b64url()),
    )
    .session(&es)
    .idem(&idem_key())
    .device_op_raw(&ch, &sig)
    .send()
    .await
    .assert_error(403, "native_app_required");
    assert!(
        app.db(move |c| pvault_server::db::challenges::get(c, &ch))
            .unwrap()
            .used_at
            .is_none()
    );

    // Another account's device → 404 (after a valid signature).
    revoke_req(&app, &s, &dev, &acct, bob_dev.device_id, b"")
        .await
        .assert_error(404, "not_found");
    // Bad signature (signed for another target) → signature_invalid.
    let ch = app.challenge(acct.account_id, dev.device_id, Purpose::Op);
    let sig = dev.sign_op(
        OpCode::RevokeDevice,
        ch,
        acct.account_id,
        OpTarget::Device(ext.device_id),
        b"",
    );
    app.req(
        Method::POST,
        &format!("/v1/devices/{}/revoke", dev.device_id.to_b64url()),
    )
    .session(&s)
    .idem(&idem_key())
    .device_op_raw(&ch, &sig)
    .send()
    .await
    .assert_error(401, "signature_invalid");
    // No idempotency key → 400.
    let ch = app.challenge(acct.account_id, dev.device_id, Purpose::Op);
    let sig = dev.sign_op(
        OpCode::RevokeDevice,
        ch,
        acct.account_id,
        OpTarget::Device(dev.device_id),
        b"",
    );
    app.req(
        Method::POST,
        &format!("/v1/devices/{}/revoke", dev.device_id.to_b64url()),
    )
    .session(&s)
    .device_op_raw(&ch, &sig)
    .send()
    .await
    .assert_error(400, "bad_request");
    // Bad bodies: unknown field, over-long or control-character reason.
    for body in [
        br#"{"why":"x"}"#.to_vec(),
        format!(r#"{{"reason":"{}"}}"#, "r".repeat(65)).into_bytes(),
        br#"{"reason":"a\nb"}"#.to_vec(),
    ] {
        revoke_req(&app, &s, &dev, &acct, ext.device_id, &body)
            .await
            .assert_error(400, "bad_request");
    }
    // Nothing was revoked.
    assert!(device_row(&app, ext.device_id).revoked_at.is_none());
}

#[tokio::test]
async fn revoke_through_the_api_challenge_and_idempotent_replay() {
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("alex");
    // Op challenge from the endpoint (not the harness), then sign-out, replayed with the same key.
    let r = app
        .req(Method::POST, "/v1/auth/challenge")
        .session(&s)
        .json(&json!({ "account_id": acct.account_id.to_b64url(), "device_id": dev.device_id.to_b64url(), "purpose": "op" }))
        .send()
        .await;
    let ch: [u8; 32] = arr(&r.json()["challenge"]);
    let sig = dev.sign_op(
        OpCode::RevokeDevice,
        ch,
        acct.account_id,
        OpTarget::Device(dev.device_id),
        b"{}",
    );
    let k = idem_key();
    let send = || {
        app.req(
            Method::POST,
            &format!("/v1/devices/{}/revoke", dev.device_id.to_b64url()),
        )
        .session(&s)
        .idem(&k)
        .json(&json!({}))
        .device_op_raw(&ch, &sig)
        .send()
    };
    send().await.assert_status(204);
    // The session is now ended by the revocation itself, so the replay is refused by the session
    // check rather than answered from the store.
    send().await.assert_error(401, "device_revoked");
}

#[tokio::test]
async fn audit_and_logs_hold_no_secrets() {
    let app = TestApp::new().await;
    let (acct, dev, _s) = app.seed_account_with_device("alex");
    let s = api_login(&app, &acct, &dev, Some([1; 16])).await;
    let all = app.db(|c| {
        let n = audit::verify_chain(c)?;
        assert!(n.is_none(), "audit chain broken at {n:?}");
        Ok(c.query_row(
            "SELECT group_concat(detail) || group_concat(coalesce(node_name, '')) FROM audit_log",
            [],
            |r| r.get::<_, String>(0),
        )?)
    });
    for secret in [acct.auth_key_b64(), s.token.clone(), b64(&s.next_challenge)] {
        assert!(!all.contains(&secret));
    }
}

// --- review 2026-11-13 regressions ---------------------------------------------------------------

/// A garbage `auth/unlock` for `dev` from `node` (challenge + all-zero signature): 401.
async fn garbage_unlock(
    app: &TestApp,
    acct: &TestAccount,
    dev: &TestDevice,
    node: &Node,
) -> TestResponse {
    let r = challenge_from(app, acct.account_id, dev.device_id, "unlock", node).await;
    r.assert_status(200);
    let ch: [u8; 32] = arr(&r.json()["challenge"]);
    app.req(Method::POST, "/v1/auth/unlock")
        .from(node)
        .json(&unlock_body(
            acct.account_id,
            dev.device_id,
            ch,
            [0; 64],
            [0; 16],
        ))
        .send()
        .await
}

fn pushes_titled(app: &TestApp, title: &'static str) -> Vec<String> {
    app.db(move |c| {
        let mut st = c.prepare("SELECT message FROM push_outbox WHERE title = ?1 ORDER BY id")?;
        let v = st
            .query_map([title], |r| r.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        Ok(v)
    })
}

/// Finding 1 (was the PoC `unauthenticated_devsig_lockout`): a gated caller who knows only
/// `(account_id, device_id)` sends 10 garbage `auth/unlock`s from LAPTOP. That blocks the
/// `(device, LAPTOP)` pair only: the owner's login from PHONE, the live session's refresh and the
/// hostile recovery's cancel all still work (they used to answer 429).
#[tokio::test]
async fn unauthenticated_devsig_failures_block_only_their_node() {
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("alex");
    let rdev = TestDevice::new(Platform::Linux);
    let r = app
        .req(Method::POST, "/v1/recover/start")
        .from(&LAPTOP)
        .json(&json!({
            "account_id": acct.account_id.to_b64url(),
            "recovery_auth_key": b64(acct.recovery_auth_key.expose_secret()),
            "device": {"device_id": rdev.device_id.to_b64url(), "name": "attacker",
                       "platform": "linux", "sign_alg": 1, "sign_pk": b64(&rdev.sign_pk)},
        }))
        .send()
        .await;
    r.assert_status(202);
    let rid: [u8; 16] = arr(&r.json()["recovery_id"]);

    for _ in 0..10 {
        garbage_unlock(&app, &acct, &dev, &LAPTOP)
            .await
            .assert_error(401, "signature_invalid");
    }
    // That pair is blocked now, even with a valid signature from LAPTOP.
    garbage_unlock(&app, &acct, &dev, &LAPTOP)
        .await
        .assert_error(429, "rate_limited");
    let r = challenge_from(&app, acct.account_id, dev.device_id, "login", &LAPTOP).await;
    let ch: [u8; 32] = arr(&r.json()["challenge"]);
    app.req(Method::POST, "/v1/auth/login")
        .from(&LAPTOP)
        .json(&login_body(&acct, &dev, ch, None))
        .send()
        .await
        .assert_error(429, "rate_limited");
    assert_eq!(
        rate_failures(&app, keys::device_sig(&dev.device_id, LAPTOP.stable_id)),
        10
    );
    assert_eq!(
        rate_failures(&app, keys::device_sig(&dev.device_id, PHONE.stable_id)),
        0
    );

    // The owner, from PHONE: login works.
    let _ = api_login(&app, &acct, &dev, None).await;
    // The live session refreshes.
    let r = app
        .req(Method::POST, "/v1/session/refresh")
        .session(&s)
        .json(&refresh_body(&dev, &acct, s.next_challenge))
        .send()
        .await;
    let s = session_of(&r);
    // And cancels the hostile recovery.
    app.grant_stepup(&s, StepUpPurpose::RecoverCancel, Some(rid.to_vec()));
    let r = app
        .req(Method::POST, &format!("/v1/recover/{}/cancel", b64(&rid)))
        .session(&s)
        .idem(&idem_key())
        .device_op(
            &dev,
            acct.account_id,
            OpCode::RecoveryCancel,
            OpTarget::Recovery(RecoveryId::from_bytes(rid)),
        )
        .send()
        .await;
    assert!(r.status.is_success(), "cancel: {} {:?}", r.status, r.code());
    // 10 failures is far below the per-device alert threshold: no alert.
    assert!(pushes_titled(&app, "Password Vault: forged device signatures").is_empty());
    // 15 min later LAPTOP may try again.
    app.advance(15 * MIN);
    let r = challenge_from(&app, acct.account_id, dev.device_id, "login", &LAPTOP).await;
    let ch: [u8; 32] = arr(&r.json()["challenge"]);
    app.req(Method::POST, "/v1/auth/login")
        .from(&LAPTOP)
        .json(&login_body(&acct, &dev, ch, None))
        .send()
        .await
        .assert_status(200);
}

/// Finding 1: the per-device count across all nodes only alerts (Pushover at 50 in 24 h, then at
/// 250, 500, …) and never blocks a node below its own pair limit.
#[tokio::test]
async fn devsig_failures_across_nodes_alert_but_never_block() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let phone = TestDevice::new(Platform::Android);
    app.seed_device(&acct, &phone);
    let title = "Password Vault: forged device signatures";
    // 45 failures from LAPTOP (10 per 15 min, then that pair is blocked until the window ends) …
    for round in [10, 10, 10, 10, 5] {
        for _ in 0..round {
            garbage_unlock(&app, &acct, &phone, &LAPTOP)
                .await
                .assert_error(401, "signature_invalid");
        }
        app.advance(15 * MIN);
    }
    // … and 4 from PHONE: 49 in 24 h, no alert yet.
    for _ in 0..4 {
        garbage_unlock(&app, &acct, &phone, &PHONE)
            .await
            .assert_error(401, "signature_invalid");
    }
    assert!(pushes_titled(&app, title).is_empty());
    // PHONE is under its own pair limit: the device still signs in there.
    let _ = api_login(&app, &acct, &phone, Some([7; 16])).await;
    // The 50th pushes once, naming the device and the sender's node.
    garbage_unlock(&app, &acct, &phone, &LAPTOP)
        .await
        .assert_error(401, "signature_invalid");
    let p = pushes_titled(&app, title);
    assert_eq!(p.len(), 1, "{p:?}");
    assert!(p[0].contains("Count: 50 in 24 hours."), "{p:?}");
    assert!(p[0].contains("From: "), "{p:?}");
    garbage_unlock(&app, &acct, &phone, &LAPTOP)
        .await
        .assert_error(401, "signature_invalid");
    assert_eq!(pushes_titled(&app, title).len(), 1);
    // Still nothing blocks PHONE.
    let _ = api_login(&app, &acct, &phone, Some([7; 16])).await;
}

/// Finding 1: device-op signature failures inside a session count against that session only; another
/// device's session still revokes, and a fresh session of the same device isn't blocked either.
#[tokio::test]
async fn device_op_failures_block_only_their_session() {
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("alex");
    let rogue = TestDevice::new(Platform::Linux);
    app.seed_device(&acct, &rogue);
    let rs = app.login(&acct, &rogue, SessionKind::Mp, &LAPTOP);
    let target = TestDevice::new(Platform::Linux);
    app.seed_device(&acct, &target);
    // The rogue session sends 10 bad device-op signatures.
    for _ in 0..10 {
        app.req(
            Method::POST,
            &format!("/v1/devices/{}/revoke", dev.device_id.to_b64url()),
        )
        .from(&LAPTOP)
        .session(&rs)
        .idem(&idem_key())
        .body(b"{}".to_vec())
        .header("content-type", "application/json")
        .device_op_raw(&[1; 32], &[2; 64])
        .send()
        .await
        .assert_error(401, "signature_invalid");
    }
    // That session is blocked …
    app.grant_stepup(
        &rs,
        StepUpPurpose::Revoke,
        Some(target.device_id.as_bytes().to_vec()),
    );
    app.req(
        Method::POST,
        &format!("/v1/devices/{}/revoke", target.device_id.to_b64url()),
    )
    .from(&LAPTOP)
    .session(&rs)
    .idem(&idem_key())
    .body(b"{}".to_vec())
    .header("content-type", "application/json")
    .device_op(
        &rogue,
        acct.account_id,
        OpCode::RevokeDevice,
        OpTarget::Device(target.device_id),
    )
    .send()
    .await
    .assert_error(429, "rate_limited");
    // … the owner's session on another device still revokes the rogue device.
    app.grant_stepup(
        &s,
        StepUpPurpose::Revoke,
        Some(rogue.device_id.as_bytes().to_vec()),
    );
    revoke_req(&app, &s, &dev, &acct, rogue.device_id, b"{}")
        .await
        .assert_status(204);
    assert_eq!(
        rate_failures(&app, keys::device_sig_session(&rs.session_id)),
        10
    );
    assert_eq!(
        rate_failures(&app, keys::device_sig(&rogue.device_id, LAPTOP.stable_id)),
        0
    );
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

/// Finding 2 (was the PoC `authkey_limit_race`): 40 concurrent wrong `AuthKey`s from one node used to
/// all reach Argon2id (40 × 401). The block check and the count are now one transaction before the
/// work, so exactly the free allowance (5) is checked and the rest are refused first.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_wrong_auth_keys_get_at_most_five_checks() {
    let app = TestApp::new().await;
    let (acct, _dev, _s) = app.seed_account_with_device("alex");
    let mut futs = Vec::new();
    for i in 0..40u8 {
        let d = TestDevice::new(Platform::Linux);
        let body = json!({
            "account_id": acct.account_id.to_b64url(),
            "auth_key": b64(&[i + 1; 32]),
            "device": {"device_id": d.device_id.to_b64url(), "name": "x", "platform": "linux",
                       "sign_alg": 1, "sign_pk": b64(&d.sign_pk)},
        });
        futs.push(Box::pin(
            app.req(Method::POST, "/v1/enrol/begin").json(&body).send(),
        ));
    }
    let rs = join_all(futs).await;
    let c401 = rs.iter().filter(|r| r.status.as_u16() == 401).count();
    let c429 = rs.iter().filter(|r| r.status.as_u16() == 429).count();
    assert_eq!((c401, c429), (5, 35), "{c401} checked, {c429} refused");
    assert_eq!(
        rate_failures(&app, keys::auth_key(&acct.account_id, PHONE.stable_id)),
        5
    );
    // Five mismatches: below the alert threshold.
    assert!(pushes_titled(&app, "Password Vault: failed sign-ins").is_empty());
    // Another node is not affected.
    let d = TestDevice::new(Platform::Linux);
    app.req(Method::POST, "/v1/enrol/begin")
        .from(&LAPTOP)
        .json(&json!({
            "account_id": acct.account_id.to_b64url(),
            "auth_key": b64(&[9; 32]),
            "device": {"device_id": d.device_id.to_b64url(), "name": "x", "platform": "linux",
                       "sign_alg": 1, "sign_pk": b64(&d.sign_pk)},
        }))
        .send()
        .await
        .assert_error(401, "invalid_credentials");
}

/// Finding 2: the sign-in alert fires at every band (10, 50, 100, …), not only at exactly the 10th.
#[tokio::test]
async fn auth_key_alert_fires_per_band() {
    let app = TestApp::new().await;
    let (acct, dev, _s) = app.seed_account_with_device("alex");
    let title = "Password Vault: failed sign-ins";
    let wrong = |node: &'static Node| {
        let app = &app;
        let acct = &acct;
        let dev = &dev;
        async move {
            let r = challenge_from(app, acct.account_id, dev.device_id, "login", node).await;
            let ch: [u8; 32] = arr(&r.json()["challenge"]);
            let mut b = login_body(acct, dev, ch, None);
            b["auth_key"] = json!(b64(&[3; 32]));
            app.req(Method::POST, "/v1/auth/login")
                .from(node)
                .json(&b)
                .send()
                .await
                .assert_error(401, "invalid_credentials");
        }
    };
    // 10 failures across two nodes (5 each, the per-node allowance): one alert.
    for _ in 0..5 {
        wrong(&PHONE).await;
        wrong(&LAPTOP).await;
    }
    let p = pushes_titled(&app, title);
    assert_eq!(p.len(), 1);
    assert!(p[0].contains("Count: 10 in 24 hours."), "{p:?}");
    // Up to 49: no new alert; the 50th: a second one.
    let key = keys::alert_auth_key(&acct.account_id);
    let now = app.now();
    app.db(move |c| {
        c.execute(
            "UPDATE rate_limits SET failures = 49 WHERE key = ?1 AND window_start <= ?2",
            rusqlite::params![key, now],
        )?;
        Ok(())
    });
    app.advance(15 * MIN);
    wrong(&PHONE).await;
    let p = pushes_titled(&app, title);
    assert_eq!(p.len(), 2);
    assert!(p[1].contains("Count: 50 in 24 hours."), "{p:?}");
}

/// Finding 3 (was the PoC `stale_web_cookie_blocks_next_login`): `session/end` expires the web
/// cookie, a session route answering 401 to a dead cookie expires it too (but not a refreshable
/// expiry), and `auth/challenge` ignores a dead cookie for the session-less purposes.
#[tokio::test]
async fn dead_web_cookie_is_expired_and_ignored() {
    let app = TestApp::new().await;
    let (acct, dev, _s) = app.seed_account_with_device("alex");
    let web = TestDevice::new(Platform::Web);
    app.seed_device(&acct, &web);
    let expired = "__Host-pvault=; Max-Age=0; Secure; HttpOnly; SameSite=Strict; Path=/";

    // A live web session whose 5-min TTL ran out: refreshable, the cookie is kept.
    let ws = app.login(&acct, &web, SessionKind::Web, &PHONE);
    app.advance(5 * MIN);
    let r = app
        .req(Method::GET, "/v1/session")
        .session(&ws)
        .send()
        .await;
    r.assert_error(401, "session_expired");
    assert!(r.headers.get("set-cookie").is_none());
    // auth/challenge with that cookie: a login challenge is still issued.
    let r = app
        .req(Method::POST, "/v1/auth/challenge")
        .cookie(&ws.token)
        .json(&json!({"account_id": acct.account_id.to_b64url(),
                      "device_id": web.device_id.to_b64url(), "purpose": "refresh"}))
        .send()
        .await;
    r.assert_status(200);
    // An op challenge needs the session, and says it is refreshable (no cookie change).
    let r = app
        .req(Method::POST, "/v1/auth/challenge")
        .cookie(&ws.token)
        .json(&json!({"account_id": acct.account_id.to_b64url(),
                      "device_id": web.device_id.to_b64url(), "purpose": "op"}))
        .send()
        .await;
    r.assert_error(401, "session_expired");
    assert!(r.headers.get("set-cookie").is_none());

    // session/end expires the cookie.
    let ws = app.login(&acct, &web, SessionKind::Web, &PHONE);
    let r = app
        .req(Method::POST, "/v1/session/end")
        .session(&ws)
        .json(&json!({"reason": "logout"}))
        .send()
        .await;
    r.assert_status(204);
    assert_eq!(r.headers["set-cookie"], expired);
    // A browser that kept it anyway: the next sign-in's challenge works …
    let r = app
        .req(Method::POST, "/v1/auth/challenge")
        .cookie(&ws.token)
        .json(&json!({"account_id": acct.account_id.to_b64url(),
                      "device_id": web.device_id.to_b64url(), "purpose": "login"}))
        .send()
        .await;
    r.assert_status(200);
    // … and any session route answering 401 to it expires it again.
    let r = app
        .req(Method::GET, "/v1/session")
        .session(&ws)
        .send()
        .await;
    r.assert_error(401, "session_ended");
    assert_eq!(r.headers["set-cookie"], expired);
    let r = app
        .req(Method::POST, "/v1/auth/challenge")
        .cookie(&ws.token)
        .json(&json!({"account_id": acct.account_id.to_b64url(),
                      "device_id": web.device_id.to_b64url(), "purpose": "op"}))
        .send()
        .await;
    r.assert_error(401, "session_ended");
    assert_eq!(r.headers["set-cookie"], expired);
    // A garbage cookie is dead too.
    let r = app
        .req(Method::GET, "/v1/session")
        .cookie("junk")
        .send()
        .await;
    r.assert_error(401, "unauthenticated");
    assert_eq!(r.headers["set-cookie"], expired);
    // Bearer tokens never get a Set-Cookie, and a native session/end sends none.
    let r = app
        .req(Method::GET, "/v1/session")
        .bearer("junk")
        .send()
        .await;
    r.assert_error(401, "unauthenticated");
    assert!(r.headers.get("set-cookie").is_none());
    let s = app.login(&acct, &dev, SessionKind::Mp, &PHONE);
    let r = app
        .req(Method::POST, "/v1/session/end")
        .session(&s)
        .json(&json!({"reason": "lock"}))
        .send()
        .await;
    r.assert_status(204);
    assert!(r.headers.get("set-cookie").is_none());
}
