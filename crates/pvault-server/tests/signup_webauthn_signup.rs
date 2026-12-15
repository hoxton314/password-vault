//! Sign-up (api.md §3, rows 2–3) and the registration side of the ceremony object (rows 4–5).

mod common;
mod signup_webauthn_support;

use http::Method;
use pvault_core::encoding::{decode_b64url, encode_b64url};
use pvault_server::db::meta;
use pvault_server::http::role::Platform;
use serde_json::{Value, json};
use signup_webauthn_support as wa;
use signup_webauthn_support::{Fmt, Key, Knobs, LINUX, SignupKit, WEB};

fn count(app: &common::TestApp, sql: &'static str) -> i64 {
    app.db(move |c| Ok(c.query_row(sql, [], |r| r.get::<_, i64>(0))?))
}

fn pushes(app: &common::TestApp) -> Vec<String> {
    app.db(|c| {
        let mut st = c.prepare("SELECT message FROM push_outbox ORDER BY id")?;
        let v = st
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    })
}

fn audit_events(app: &common::TestApp) -> Vec<(String, String, String)> {
    app.db(|c| {
        let mut st = c.prepare("SELECT event, outcome, detail FROM audit_log ORDER BY id")?;
        let v = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    })
}

#[tokio::test]
async fn full_signup_creates_account_and_closes_signup() {
    let app = wa::app().await;
    let (token, hash) = wa::setup_token();
    wa::install_token(&app, hash);
    let meta_v = app.req(Method::GET, "/v1/meta").send().await.json();
    assert_eq!(meta_v["signup_open"], true);

    let kit = SignupKit::new(Platform::Linux);
    let mut s = wa::begin(&app, &kit, &token).await;
    let opts = &s.ceremony["options"];
    assert_eq!(s.ceremony["kind"], "signup_register");
    assert_eq!(opts["attestation"], "direct");
    assert_eq!(
        opts["authenticatorSelection"]["userVerification"],
        "required"
    );
    assert_eq!(opts["authenticatorSelection"]["residentKey"], "discouraged");
    assert_eq!(
        opts["authenticatorSelection"]["authenticatorAttachment"],
        "cross-platform"
    );
    assert_eq!(opts["hints"], json!(["security-key"]));
    assert_eq!(opts["rp"]["id"], pvault_core::client::RP_ID);
    assert_eq!(
        decode_b64url(opts["user"]["id"].as_str().unwrap()).unwrap(),
        kit.account_id.as_bytes().to_vec()
    );
    assert!(
        s.ceremony["handoff_url"]
            .as_str()
            .unwrap()
            .starts_with(&format!("{}/ceremony#id=", pvault_core::client::WEB_ORIGIN))
    );

    let k1 = Key::new();
    let r1 = wa::register(&app, &mut s, &k1, &Knobs::ok(LINUX)).await;
    assert_eq!(r1["registered_count"], 1);
    // The next ceremony excludes the first key (api.md §2 rule 1).
    let excl = s.ceremony["options"]["excludeCredentials"]
        .as_array()
        .unwrap();
    assert_eq!(excl.len(), 1);
    assert_eq!(excl[0]["id"], k1.id_b64());
    let k2 = Key::new();
    let r2 = wa::register(&app, &mut s, &k2, &Knobs::ok(LINUX)).await;
    assert_eq!(r2["registered_count"], 2);

    let mut body = kit.finish_body(&s.signup_id, &token, &s.challenge, 0x0101);
    body["key_nicknames"] = json!([{ "credential_id": k2.id_b64(), "nickname": "Blue" }]);
    let r = app
        .req(Method::POST, "/v1/signup/finish")
        .json(&body)
        .send()
        .await;
    r.assert_status(200);
    let v = r.json();
    assert_eq!(v["session"]["kind"], "mp");
    assert_eq!(v["session"]["account_state"], "active");
    assert!(v["session"]["token"].as_str().unwrap().starts_with("pvs1."));
    // Review 2026-11-13, finding 5: every satisfied registration and the finish response name the
    // registered key (credential id, fingerprint, AAGUID, model), so the app can check that the keys
    // are the user's own before trusting the account (api.md §3, §4.5).
    for (r, k) in [(&r1, &k1), (&r2, &k2)] {
        assert_eq!(r["registered"]["credential_id"], k.id_b64());
        assert_eq!(
            r["registered"]["credential_fingerprint"],
            wa::credential_fingerprint(&k.cred_id)
        );
        assert_eq!(r["registered"]["aaguid"], wa::YK_AAGUID);
        assert!(
            r["registered"]["model"]
                .as_str()
                .unwrap()
                .contains("YubiKey")
        );
    }
    let keys = v["security_keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2);
    for k in [&k1, &k2] {
        let shown = keys
            .iter()
            .find(|x| x["credential_id"] == k.id_b64())
            .unwrap();
        assert_eq!(
            shown["credential_fingerprint"],
            wa::credential_fingerprint(&k.cred_id)
        );
        assert_eq!(shown["aaguid"], wa::YK_AAGUID);
    }
    assert_eq!(
        keys.iter()
            .find(|x| x["credential_id"] == k2.id_b64())
            .unwrap()["nickname"],
        "Blue"
    );

    // Rows (data-model §5.2).
    assert_eq!(count(&app, "SELECT COUNT(*) FROM accounts"), 1);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM webauthn_credentials"), 2);
    assert_eq!(
        count(
            &app,
            "SELECT COUNT(*) FROM webauthn_credentials WHERE sign_count = 0"
        ),
        2
    );
    assert_eq!(count(&app, "SELECT COUNT(*) FROM devices"), 1);
    assert_eq!(
        count(&app, "SELECT COUNT(*) FROM vaults WHERE head_seq = 1"),
        1
    );
    assert_eq!(
        count(
            &app,
            "SELECT COUNT(*) FROM vault_grants WHERE role = 'owner'"
        ),
        1
    );
    assert_eq!(
        count(
            &app,
            "SELECT COUNT(*) FROM items WHERE changed_seq = 1 AND deleted_at IS NULL \
             AND length(record_hash) = 32"
        ),
        1
    );
    assert_eq!(
        count(
            &app,
            "SELECT COUNT(*) FROM vault_manifests WHERE signer_epoch = 1"
        ),
        1
    );
    assert_eq!(count(&app, "SELECT COUNT(*) FROM account_manifests"), 1);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM account_epoch_keys"), 1);
    let (origin, nick): (String, String) = app.db(|c| {
        Ok(c.query_row(
            "SELECT d.enrolled_origin, (SELECT group_concat(nickname, ',') FROM
                 (SELECT nickname FROM webauthn_credentials ORDER BY nickname)) FROM devices d",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?)
    });
    assert_eq!(origin, LINUX);
    assert_eq!(nick, "Blue,YubiKey 1");
    let model: String = app.db(|c| {
        Ok(
            c.query_row("SELECT model FROM webauthn_credentials LIMIT 1", [], |r| {
                r.get(0)
            })?,
        )
    });
    assert_eq!(model, "YubiKey 5 Series with NFC");

    // D41: closed for good, token hash gone.
    assert!(app.db(meta::signup_closed));
    assert!(app.db(|c| meta::get(c, meta::SETUP_TOKEN_HASH)).is_none());
    let meta_v = app.req(Method::GET, "/v1/meta").send().await.json();
    assert_eq!(meta_v["signup_open"], false);
    assert!(
        pushes(&app)
            .iter()
            .any(|m| m.contains("The vault account was created.") && m.contains("From: iphone"))
    );
    assert!(
        audit_events(&app)
            .iter()
            .any(|(e, o, _)| e == "signup" && o == "ok")
    );

    // A retry of the processed request (CR-14) and any new sign-up.
    let r = app
        .req(Method::POST, "/v1/signup/finish")
        .json(&body)
        .send()
        .await;
    r.assert_error(409, "already_processed");
    let kit2 = SignupKit::new(Platform::Linux);
    let r = app
        .req(Method::POST, "/v1/signup/begin")
        .json(&kit2.begin_body(&token))
        .send()
        .await;
    r.assert_error(403, "signup_closed");
}

#[tokio::test]
async fn begin_refuses_web_and_extension_devices() {
    let app = wa::app().await;
    let (token, hash) = wa::setup_token();
    wa::install_token(&app, hash);
    for (p, role) in [(Platform::Web, "web"), (Platform::Extension, "extension")] {
        let kit = SignupKit::new(p);
        let r = app
            .req(Method::POST, "/v1/signup/begin")
            .json(&kit.begin_body(&token))
            .send()
            .await;
        r.assert_error(403, "native_app_required");
        assert_eq!(r.json()["error"]["details"]["role"], role);
    }
}

#[tokio::test]
async fn setup_token_rules() {
    let app = wa::app().await;
    let kit = SignupKit::new(Platform::Linux);
    // No token configured: every token is wrong.
    let (token, hash) = wa::setup_token();
    let r = app
        .req(Method::POST, "/v1/signup/begin")
        .json(&kit.begin_body(&token))
        .send()
        .await;
    r.assert_error(403, "setup_token_invalid");
    // The first failure pushed (api.md §1.8).
    assert_eq!(
        pushes(&app)
            .iter()
            .filter(|m| m.contains("A wrong sign-up setup token was sent."))
            .count(),
        1
    );
    wa::install_token(&app, hash);
    // Malformed tokens are wrong tokens, not 400s: not base64url, 31 bytes, 33 bytes, padded.
    let raw = decode_b64url(&token).unwrap();
    let padded = format!("{token}=");
    let bad = [
        "not base64!".to_owned(),
        encode_b64url(&raw[..31]),
        encode_b64url(&[raw.as_slice(), &[0]].concat()),
        padded,
    ];
    for t in &bad {
        let r = app
            .req(Method::POST, "/v1/signup/begin")
            .json(&kit.begin_body(t))
            .send()
            .await;
        r.assert_error(403, "setup_token_invalid");
    }
    // 5 failures per node per hour → blocked 24 h, even with the right token.
    let r = app
        .req(Method::POST, "/v1/signup/begin")
        .json(&kit.begin_body(&token))
        .send()
        .await;
    r.assert_error(429, "rate_limited");
    // Another node is not blocked.
    let r = app
        .req(Method::POST, "/v1/signup/begin")
        .json(&kit.begin_body(&token))
        .from(&common::LAPTOP)
        .send()
        .await;
    r.assert_status(200);
    // Only one push for the first failure in the window.
    assert_eq!(
        pushes(&app)
            .iter()
            .filter(|m| m.contains("A wrong sign-up setup token was sent."))
            .count(),
        1
    );
}

#[tokio::test]
async fn begin_validates_fields_and_throttles() {
    let app = wa::app().await;
    let (token, hash) = wa::setup_token();
    wa::install_token(&app, hash);
    let kit = SignupKit::new(Platform::Linux);
    let mut b = kit.begin_body(&token);
    b["username"] = json!("x");
    app.req(Method::POST, "/v1/signup/begin")
        .json(&b)
        .send()
        .await
        .assert_error(400, "bad_request");
    let mut b = kit.begin_body(&token);
    b["device"]["sign_pk"] = json!(encode_b64url(&[1u8; 31]));
    app.req(Method::POST, "/v1/signup/begin")
        .json(&b)
        .send()
        .await
        .assert_error(400, "bad_request");
    let mut b = kit.begin_body(&token);
    b["extra"] = json!(1);
    app.req(Method::POST, "/v1/signup/begin")
        .json(&b)
        .send()
        .await
        .assert_error(400, "bad_request");
    // 10 begins per node per hour (api.md §1.8).
    for _ in 0..10 {
        app.req(Method::POST, "/v1/signup/begin")
            .json(&kit.begin_body(&token))
            .send()
            .await
            .assert_status(200);
    }
    app.req(Method::POST, "/v1/signup/begin")
        .json(&kit.begin_body(&token))
        .send()
        .await
        .assert_error(429, "rate_limited");
}

#[tokio::test]
async fn registration_rejections() {
    let app = wa::app().await;
    let (token, hash) = wa::setup_token();
    wa::install_token(&app, hash);
    let kit = SignupKit::new(Platform::Linux);
    let s = wa::begin(&app, &kit, &token).await;
    let ok = Knobs::ok(LINUX);
    let mut cases: Vec<(&str, Knobs, &str)> = Vec::new();
    let mut k = ok.clone();
    k.uv = false;
    cases.push(("UV=0", k, "uv_missing"));
    let mut k = ok.clone();
    k.up = false;
    cases.push(("UP=0", k, "uv_missing"));
    let mut k = ok.clone();
    k.be = true;
    cases.push(("BE=1", k, "synced_credential"));
    let mut k = ok.clone();
    k.be = true;
    k.bs = true;
    cases.push(("synced passkey", k, "synced_credential"));
    cases.push((
        "AAGUID not listed",
        ok.clone().aaguid(wa::OTHER_AAGUID),
        "not_allowed_authenticator",
    ));
    let mut k = ok.clone();
    k.untrusted = true;
    cases.push(("untrusted CA", k, "not_allowed_authenticator"));
    let mut k = ok.clone();
    k.fmt = Fmt::None;
    cases.push(("fmt none", k, "not_allowed_authenticator"));
    let mut k = ok.clone();
    k.fmt = Fmt::PackedSelf;
    cases.push(("self attestation", k, "not_allowed_authenticator"));
    // D38: a Linux sign-up must carry the Linux label; the web origin is allowed in general but
    // not for this platform.
    cases.push(("web origin on linux", Knobs::ok(WEB), "wrong_origin"));
    cases.push((
        "unknown origin",
        Knobs::ok("https://evil.example"),
        "wrong_origin",
    ));
    let mut k = ok.clone();
    k.rp_id = "example.com".into();
    cases.push(("rpIdHash", k, "wrong_rp_id"));
    let mut k = ok.clone();
    k.challenge = Some(encode_b64url(&[7u8; 32]));
    cases.push(("challenge", k, "invalid_response"));

    // One fresh sign-up per case, so the per-(account, node) block (5 failures) isn't reached.
    for (name, knobs, reason) in cases {
        let a = wa::app().await;
        let (t, h) = wa::setup_token();
        wa::install_token(&a, h);
        let st = wa::begin(&a, &SignupKit::new(Platform::Linux), &t).await;
        let cred = Key::new().register(&st.ceremony["options"], &knobs);
        let r = wa::post_credential(&a, &st.ceremony, cred).await;
        r.assert_error(422, "webauthn_failed");
        assert_eq!(
            r.json()["error"]["details"]["reason"],
            reason,
            "case {name}"
        );
        // The ceremony stays open for another try.
        let cred = Key::new().register(&st.ceremony["options"], &Knobs::ok(LINUX));
        wa::post_credential(&a, &st.ceremony, cred)
            .await
            .assert_status(200);
    }
    let mut k = ok.clone();
    k.uv = false;
    let cred = Key::new().register(&s.ceremony["options"], &k);
    wa::post_credential(&app, &s.ceremony, cred)
        .await
        .assert_error(422, "webauthn_failed");
    assert!(
        audit_events(&app)
            .iter()
            .any(|(e, o, d)| e == "webauthn_failed" && o == "fail" && d.contains("uv_missing"))
    );
}

#[tokio::test]
async fn failures_on_an_authenticated_ceremony_block_the_node() {
    let app = wa::app().await;
    let (token, hash) = wa::setup_token();
    wa::install_token(&app, hash);
    let kit = SignupKit::new(Platform::Linux);
    let s = wa::begin(&app, &kit, &token).await;
    let mut bad = Knobs::ok(LINUX);
    bad.uv = false;
    for _ in 0..5 {
        let cred = Key::new().register(&s.ceremony["options"], &bad);
        wa::post_credential(&app, &s.ceremony, cred)
            .await
            .assert_error(422, "webauthn_failed");
    }
    // Blocked now, even for a good response; the ceremony is still open afterwards.
    let good = Key::new().register(&s.ceremony["options"], &Knobs::ok(LINUX));
    wa::post_credential(&app, &s.ceremony, good)
        .await
        .assert_error(429, "rate_limited");
    // Garbage credential: invalid_response.
    app.advance(60_000);
    let r = wa::post_credential(&app, &s.ceremony, json!({ "id": 1 })).await;
    r.assert_error(422, "webauthn_failed");
    assert_eq!(r.json()["error"]["details"]["reason"], "invalid_response");
}

#[tokio::test]
async fn same_key_twice_in_one_signup_is_excluded() {
    let app = wa::app().await;
    let (token, hash) = wa::setup_token();
    wa::install_token(&app, hash);
    let kit = SignupKit::new(Platform::Linux);
    let mut s = wa::begin(&app, &kit, &token).await;
    let k1 = Key::new();
    let first = s.ceremony.clone();
    wa::register(&app, &mut s, &k1, &Knobs::ok(LINUX)).await;
    // The same credential id again on the next ceremony (an authenticator that ignored
    // excludeCredentials): the crate refuses it.
    let r = wa::post_credential(
        &app,
        &s.ceremony,
        k1.register(&s.ceremony["options"], &Knobs::ok(LINUX)),
    )
    .await;
    r.assert_error(422, "webauthn_failed");
    assert_eq!(
        r.json()["error"]["details"]["reason"],
        "excluded_credential"
    );
    // The first ceremony is single use.
    let r = wa::post_credential(
        &app,
        &first,
        Key::new().register(&first["options"], &Knobs::ok(LINUX)),
    )
    .await;
    r.assert_error(410, "ceremony_expired");
}

#[tokio::test]
async fn finish_needs_two_keys() {
    let app = wa::app().await;
    let (token, hash) = wa::setup_token();
    wa::install_token(&app, hash);
    let kit = SignupKit::new(Platform::Linux);
    let mut s = wa::begin(&app, &kit, &token).await;
    wa::register(&app, &mut s, &Key::new(), &Knobs::ok(LINUX)).await;
    let r = app
        .req(Method::POST, "/v1/signup/finish")
        .json(&kit.finish_body(&s.signup_id, &token, &s.challenge, 0x0101))
        .send()
        .await;
    r.assert_error(403, "webauthn_required");
    assert_eq!(r.json()["error"]["details"]["registered_count"], 1);
}

async fn two_keys(app: &common::TestApp, kit: &SignupKit, token: &str) -> wa::Started {
    let mut s = wa::begin(app, kit, token).await;
    for _ in 0..2 {
        wa::register(app, &mut s, &Key::new(), &Knobs::ok(LINUX)).await;
    }
    s
}

async fn finish(app: &common::TestApp, body: &Value) -> common::TestResponse {
    app.req(Method::POST, "/v1/signup/finish")
        .json(body)
        .send()
        .await
}

#[tokio::test]
async fn finish_rejections() {
    let app = wa::app().await;
    let (token, hash) = wa::setup_token();
    wa::install_token(&app, hash);
    let kit = SignupKit::new(Platform::Linux);
    let s = two_keys(&app, &kit, &token).await;
    let good = kit.finish_body(&s.signup_id, &token, &s.challenge, 0x0101);

    // Wrong token → 403 (and counted).
    let (other, _) = wa::setup_token();
    let mut b = good.clone();
    b["setup_token"] = json!(other);
    finish(&app, &b)
        .await
        .assert_error(403, "setup_token_invalid");

    // Unknown sign-up.
    let mut b = good.clone();
    b["signup_id"] = json!(encode_b64url(&[9u8; 16]));
    finish(&app, &b).await.assert_error(404, "not_found");

    // A bundle that isn't the one the manifest commits to.
    let mut b = good.clone();
    b["bundle_kek"] = json!(encode_b64url(&[1u8; 105]));
    let r = finish(&app, &b).await;
    r.assert_error(422, "manifest_invalid");

    // Another grant than the manifest's hash.
    let mut b = good.clone();
    b["vault"]["grant"] = json!(encode_b64url(&[3u8; 1168]));
    finish(&app, &b).await.assert_error(422, "manifest_invalid");

    // Wrong length fields → 400.
    let mut b = good.clone();
    b["user_kem_pk"] = json!(encode_b64url(&[1u8; 10]));
    finish(&app, &b).await.assert_error(400, "bad_request");

    // The manifest's item isn't a vault_settings item (signed for type 1, sent as type 1).
    let mut kit_login = SignupKit::new(Platform::Linux);
    kit_login.sign(0x0001, None);
    let s_login = two_keys(&app, &kit_login, &token).await;
    let b = kit_login.finish_body(&s_login.signup_id, &token, &s_login.challenge, 0x0001);
    let r = finish(&app, &b).await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(r.json()["error"]["details"]["reason"], "vault_settings");

    // A manifest that isn't seq-1 sign-up material (recovery_gen 2).
    let mut kit_gen = SignupKit::new(Platform::Linux);
    kit_gen.sign(0x0101, Some(&|b| b.recovery_gen = 2));
    let s_gen = two_keys(&app, &kit_gen, &token).await;
    let b = kit_gen.finish_body(&s_gen.signup_id, &token, &s_gen.challenge, 0x0101);
    finish(&app, &b).await.assert_error(422, "manifest_invalid");

    // KdfParams below the floor (the manifest carries them too, so this is the defence in depth).
    let mut b = good.clone();
    let mut kdf = decode_b64url(b["kdf_params"].as_str().unwrap()).unwrap();
    kdf[1..5].copy_from_slice(&1024u32.to_be_bytes());
    b["kdf_params"] = json!(encode_b64url(&kdf));
    finish(&app, &b).await.assert_error(422, "kdf_below_floor");

    // A bad device signature burns the challenge.
    let mut b = good.clone();
    b["device_sig"] = json!(encode_b64url(&[0u8; 64]));
    finish(&app, &b)
        .await
        .assert_error(401, "signature_invalid");
    finish(&app, &good)
        .await
        .assert_error(401, "signature_invalid");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM accounts"), 0);
    assert!(!app.db(meta::signup_closed));
}

#[tokio::test]
async fn finish_after_signup_expiry() {
    let app = wa::app().await;
    let (token, hash) = wa::setup_token();
    wa::install_token(&app, hash);
    let kit = SignupKit::new(Platform::Linux);
    let s = two_keys(&app, &kit, &token).await;
    app.advance(15 * 60_000 + 1);
    let r = finish(
        &app,
        &kit.finish_body(&s.signup_id, &token, &s.challenge, 0x0101),
    )
    .await;
    r.assert_error(410, "ceremony_expired");
}

#[tokio::test]
async fn ceremony_get() {
    let app = wa::app().await;
    let (token, hash) = wa::setup_token();
    wa::install_token(&app, hash);
    let kit = SignupKit::new(Platform::Linux);
    let s = wa::begin(&app, &kit, &token).await;
    let id = s.ceremony["ceremony_id"].as_str().unwrap();
    let r = wa::get_ceremony(&app, id).await;
    r.assert_status(200);
    let v = r.json();
    assert_eq!(v["kind"], "signup_register");
    assert_eq!(v["device_name"], "Test laptop");
    assert_eq!(v["platform"], "linux");
    assert_eq!(v["satisfied"], false);
    assert_eq!(v["options"], s.ceremony["options"]);
    let fp = v["fingerprint"].as_str().unwrap();
    assert_eq!(fp.len(), 19);
    assert_eq!(fp.split(' ').count(), 4);

    wa::get_ceremony(&app, &encode_b64url(&[0u8; 16]))
        .await
        .assert_error(404, "not_found");
    wa::get_ceremony(&app, "nope")
        .await
        .assert_error(400, "bad_request");
    app.advance(5 * 60_000);
    wa::get_ceremony(&app, id)
        .await
        .assert_error(410, "ceremony_expired");
    // 30 ceremony requests per node per minute.
    let mut last = None;
    for _ in 0..30 {
        last = Some(wa::get_ceremony(&app, id).await);
    }
    last.unwrap().assert_error(429, "rate_limited");
}
