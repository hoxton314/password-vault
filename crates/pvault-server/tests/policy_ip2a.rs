//! IP-2a: the install policy's server part (install-policy.md §3, §4), gate mode `none` and session
//! peer binding (api.md §21), the feature switches (§3.10) and the per-account flags of
//! `GET /v1/session` (data-model §20.1).
//!
//! The policy installs process-wide values (`policy::runtime`) when an app is built, so every test
//! here holds [`LOCK`] for its whole run: tests with different policies never overlap.

mod common;

use std::sync::Arc;

use common::*;
use http::Method;
use pvault_core::device::StepUpPurpose;
use pvault_server::auth::session::{NewSession, absolute_expiry};
use pvault_server::config::Config;
use pvault_server::db::accounts::{AccountState, DEFAULT_MP_MAX_AGE_S};
use pvault_server::db::sessions::SessionKind;
use pvault_server::gate::{Gate, NodeIdentity, NoneGate};
use pvault_server::http::role::Platform;
use pvault_server::policy::{GateMode, PeerBinding, ServerPolicyConfig};
use serde_json::json;

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn lock() -> tokio::sync::MutexGuard<'static, ()> {
    LOCK.lock().await
}

fn with_policy(text: &str) -> impl FnOnce(&mut Config) + '_ {
    move |c: &mut Config| c.policy = ServerPolicyConfig::from_policy_toml(text).unwrap()
}

/// An app in gate mode `none` with `policy` (whose `gate.mode` must be `none`).
async fn none_app(policy: &str) -> TestApp {
    let mut app = TestApp::with_config(with_policy(policy)).await;
    let p = app.state.config.policy.clone();
    assert_eq!(p.gate_mode, GateMode::None);
    app.state.gate = Arc::new(Gate::new_none(
        NoneGate {
            sources: p.gate_sources.clone(),
            binding: p.peer_binding,
        },
        app.clock.clone(),
    ));
    app.api = pvault_server::app::api_router(app.state.clone());
    app
}

/// A session for `dev` bound to `key` (what login stores under the app's binding).
fn session_bound(app: &TestApp, acct: &TestAccount, dev: &TestDevice, key: String) -> TestSession {
    let now = app.now();
    let new = NewSession {
        account_id: acct.account_id,
        device_id: dev.device_id,
        kind: SessionKind::Mp,
        node_stable_id: key,
        absolute_expires_at: absolute_expiry(SessionKind::Mp, now, now, DEFAULT_MP_MAX_AGE_S),
        account_state: AccountState::Active,
    };
    let rng = app.state.rng.clone();
    let issued = app.db(move |c| pvault_server::auth::session::create(c, rng.as_ref(), now, &new));
    TestSession {
        session_id: issued.session_id,
        token: issued.token().to_owned(),
        kind: SessionKind::Mp,
        next_challenge: issued.next_challenge.challenge,
    }
}

#[tokio::test]
async fn meta_carries_the_strict_policy_by_default() {
    let _g = lock().await;
    let app = TestApp::new().await;
    assert!(!app.state.config.policy.present);
    let r = app.req(Method::GET, "/v1/meta").send().await;
    r.assert_status(200);
    let p = &r.json()["policy"];
    assert_eq!(p["preset"], "strict");
    assert_eq!(p["min_security_keys"], 2);
    assert_eq!(p["authenticators"], "mds_l1");
    assert_eq!(p["keyless_allowed"], false);
    assert_eq!(p["keyless_delay_min_s"], 3600);
    assert_eq!(p["keyless_delay_default_s"], 86_400);
    assert_eq!(p["mp_max_age_s_max"], 14 * 86_400);
    assert_eq!(p["stepup_validity_s"], 300);
    assert_eq!(p["recovery_cooldown_s"], 86_400);
    assert_eq!(p["recovery_claim_window_s"], 259_200);
    assert_eq!(p["web_session_s"], 43_200);
    assert_eq!(
        p["features"],
        json!({ "web_viewer": true, "hibp": true, "paste": true })
    );
    assert_eq!(p["gate"], "tailscale");
    assert!(p["client_anchor_sha256"].is_null());
    // The meta object parses as pvault-core's wire shape.
    let parsed: pvault_core::policy::ServerPolicy = serde_json::from_value(p.clone()).unwrap();
    assert_eq!(parsed, ServerPolicyConfig::STRICT.meta());
}

#[tokio::test]
async fn meta_reports_configured_values() {
    let _g = lock().await;
    let hash = "ab".repeat(32);
    let text = format!(
        "preset = \"balanced\"\nclient_anchor_sha256 = \"{hash}\"\n[accounts]\nmin_security_keys = 1\n\
         [recovery]\ncooldown = \"12h\"\n"
    );
    let app = TestApp::with_config(with_policy(&text)).await;
    let p = app.req(Method::GET, "/v1/meta").send().await.json()["policy"].clone();
    assert_eq!(p["preset"], "balanced");
    assert_eq!(p["min_security_keys"], 1);
    assert_eq!(p["recovery_cooldown_s"], 43_200);
    assert_eq!(p["client_anchor_sha256"], hash);
}

#[tokio::test]
async fn session_shows_the_account_policy_flags() {
    let _g = lock().await;
    let app = TestApp::new().await;
    let dev = TestDevice::new(Platform::Linux);
    let acct = app.seed_account("alice", dev.device_id);
    app.seed_device(&acct, &dev);
    let s = app.login(&acct, &dev, SessionKind::Mp, &PHONE);
    let r = app.req(Method::GET, "/v1/session").session(&s).send().await;
    r.assert_status(200);
    let j = r.json();
    assert_eq!(j["account_mode"], "keyed");
    assert_eq!(j["mp_max_age_s"], DEFAULT_MP_MAX_AGE_S);
    assert!(j["action_delay_s"].is_null());
    // The seeded account has no security keys: below the Strict minimum of 2.
    assert_eq!(j["below_key_count"], true);
    assert_eq!(j["keys_below_authenticator_policy"], false);
    let acct_view: pvault_core::policy::ServerAccount = serde_json::from_value(j).unwrap();
    assert_eq!(
        acct_view.account_mode,
        Some(pvault_core::policy::ServerMode::Keyed)
    );
}

#[tokio::test]
async fn feature_switches_answer_feature_disabled() {
    let _g = lock().await;
    let app = TestApp::with_config(with_policy("[features]\nhibp = false\npaste = false")).await;
    let dev = TestDevice::new(Platform::Linux);
    let acct = app.seed_account("alice", dev.device_id);
    app.seed_device(&acct, &dev);
    let s = app.login(&acct, &dev, SessionKind::Mp, &PHONE);
    app.req(Method::POST, "/v1/hibp/ranges")
        .session(&s)
        .json(&json!({ "prefixes": ["ABCDE"] }))
        .send()
        .await
        .assert_error(403, "feature_disabled");
    app.req(Method::GET, "/v1/pastes")
        .session(&s)
        .send()
        .await
        .assert_error(403, "feature_disabled");
    app.req(Method::GET, "/v1/paste-devices")
        .session(&s)
        .send()
        .await
        .assert_error(403, "feature_disabled");
    // Still on: the paste list on a default server.
    drop(app);
    let app = TestApp::new().await;
    let dev = TestDevice::new(Platform::Linux);
    let acct = app.seed_account("alice", dev.device_id);
    app.seed_device(&acct, &dev);
    let s = app.login(&acct, &dev, SessionKind::Mp, &PHONE);
    let r = app.req(Method::GET, "/v1/pastes").session(&s).send().await;
    assert_ne!(r.code().as_deref(), Some("feature_disabled"));
}

#[tokio::test]
async fn web_viewer_off_ends_web_sessions() {
    let _g = lock().await;
    let app = TestApp::with_config(with_policy("[features]\nweb_viewer = false")).await;
    let dev = TestDevice::new(Platform::Web);
    let acct = app.seed_account("alice", dev.device_id);
    app.seed_device(&acct, &dev);
    let s = app.login(&acct, &dev, SessionKind::Web, &PHONE);
    app.req(Method::GET, "/v1/session")
        .cookie(&s.token)
        .send()
        .await
        .assert_error(403, "feature_disabled");
}

#[tokio::test]
async fn gate_none_accepts_any_address_the_proxy_forwards() {
    let _g = lock().await;
    let app = none_app("[gate]\nmode = \"none\"").await;
    for peer in ["198.51.100.7", "2001:db8::1", "100.64.0.99"] {
        app.req(Method::GET, "/v1/meta")
            .peer(Some(peer))
            .send()
            .await
            .assert_status(200);
    }
    let r = app
        .req(Method::GET, "/v1/meta")
        .peer(Some("198.51.100.7"))
        .send()
        .await;
    assert_eq!(r.json()["policy"]["gate"], "none");
    // The header is still required, exactly one bare address.
    app.req(Method::GET, "/v1/meta")
        .peer(None)
        .send()
        .await
        .assert_error(403, "gate_denied");
    app.req(Method::GET, "/v1/meta")
        .peer(Some("198.51.100.7, 10.0.0.1"))
        .send()
        .await
        .assert_error(403, "gate_denied");
    app.req(Method::GET, "/v1/meta")
        .peer(Some("example.com"))
        .send()
        .await
        .assert_error(403, "gate_denied");
}

#[tokio::test]
async fn gate_none_sources_restrict_the_peer() {
    let _g = lock().await;
    let app =
        none_app("[gate]\nmode = \"none\"\nsources = [\"10.8.0.0/24\", \"fd00:1::/64\"]").await;
    for ok in ["10.8.0.5", "fd00:1::abcd"] {
        app.req(Method::GET, "/v1/meta")
            .peer(Some(ok))
            .send()
            .await
            .assert_status(200);
    }
    for bad in ["10.8.1.5", "fd00:2::1", "198.51.100.7"] {
        app.req(Method::GET, "/v1/meta")
            .peer(Some(bad))
            .send()
            .await
            .assert_error(403, "gate_denied");
    }
    assert!(
        app.state
            .gate
            .source_allowed_for_keyless("10.8.0.9".parse().unwrap())
    );
    assert!(
        !app.state
            .gate
            .source_allowed_for_keyless("10.9.0.9".parse().unwrap())
    );
}

#[tokio::test]
async fn gate_none_without_sources_is_no_keyless_source() {
    let _g = lock().await;
    let app = none_app("[gate]\nmode = \"none\"").await;
    assert!(
        !app.state
            .gate
            .source_allowed_for_keyless("10.8.0.9".parse().unwrap())
    );
    assert!(
        TestApp::new()
            .await
            .state
            .gate
            .source_allowed_for_keyless(PHONE.addr())
    );
}

#[tokio::test]
async fn prefix_binding_follows_the_ipv6_slash_64() {
    let _g = lock().await;
    let app = none_app("[gate]\nmode = \"none\"").await;
    let dev = TestDevice::new(Platform::Linux);
    let acct = app.seed_account("alice", dev.device_id);
    app.seed_device(&acct, &dev);
    let home: std::net::IpAddr = "2001:db8:1:2::10".parse().unwrap();
    let key = NodeIdentity::from_address(home).session_key(PeerBinding::Prefix);
    assert_eq!(key, "2001:db8:1:2::/64");
    let s = session_bound(&app, &acct, &dev, key);
    for (peer, ok) in [
        ("2001:db8:1:2::10", true),
        ("2001:db8:1:2:ffff::99", true),
        ("2001:db8:1:3::10", false),
        ("198.51.100.7", false),
    ] {
        let r = app
            .req(Method::GET, "/v1/session")
            .session(&s)
            .peer(Some(peer))
            .send()
            .await;
        if ok {
            r.assert_status(200);
        } else {
            r.assert_error(401, "session_node_mismatch");
        }
    }
}

#[tokio::test]
async fn exact_and_off_bindings() {
    let _g = lock().await;
    let app = none_app("[gate]\nmode = \"none\"\n[sessions]\npeer_binding = \"exact\"").await;
    let dev = TestDevice::new(Platform::Linux);
    let acct = app.seed_account("alice", dev.device_id);
    app.seed_device(&acct, &dev);
    let ip: std::net::IpAddr = "192.0.2.10".parse().unwrap();
    let s = session_bound(
        &app,
        &acct,
        &dev,
        NodeIdentity::from_address(ip).session_key(PeerBinding::Exact),
    );
    app.req(Method::GET, "/v1/session")
        .session(&s)
        .peer(Some("192.0.2.10"))
        .send()
        .await
        .assert_status(200);
    app.req(Method::GET, "/v1/session")
        .session(&s)
        .peer(Some("192.0.2.11"))
        .send()
        .await
        .assert_error(401, "session_node_mismatch");

    let app = none_app("[gate]\nmode = \"none\"\n[sessions]\npeer_binding = \"off\"").await;
    let dev = TestDevice::new(Platform::Linux);
    let acct = app.seed_account("alice", dev.device_id);
    app.seed_device(&acct, &dev);
    let s = session_bound(&app, &acct, &dev, String::new());
    for peer in ["192.0.2.10", "2001:db8::5"] {
        app.req(Method::GET, "/v1/session")
            .session(&s)
            .peer(Some(peer))
            .send()
            .await
            .assert_status(200);
    }
}

#[tokio::test]
async fn mp_age_above_the_server_ceiling_is_refused() {
    let _g = lock().await;
    let app = TestApp::with_config(with_policy("[accounts]\nmp_max_age = \"7d\"")).await;
    let dev = TestDevice::new(Platform::Linux);
    let acct = app.seed_account("alice", dev.device_id);
    app.seed_device(&acct, &dev);
    let s = app.login(&acct, &dev, SessionKind::Mp, &PHONE);
    // The stored 14 d is capped by the ceiling in GET /v1/session.
    let j = app
        .req(Method::GET, "/v1/session")
        .session(&s)
        .send()
        .await
        .json();
    assert_eq!(j["mp_max_age_s"], 7 * 86_400);
    app.grant_stepup(&s, StepUpPurpose::Policy, None);
    let body = json!({ "auth_key": acct.auth_key_b64(), "mp_max_age_s": 8 * 86_400 });
    let r = app
        .req(Method::POST, "/v1/account/policy")
        .session(&s)
        .idem(&idem_key())
        .json(&body)
        .device_op(
            &dev,
            acct.account_id,
            pvault_core::device::OpCode::AccountPolicy,
            pvault_core::device::OpTarget::None,
        )
        .send()
        .await;
    r.assert_error(400, "bad_request");
    assert_eq!(r.json()["error"]["details"]["max"], 7 * 86_400);
}

#[tokio::test]
async fn config_whois_is_optional_only_with_gate_none() {
    let _g = lock().await;
    let dir = tempfile::tempdir().unwrap();
    let base = |extra: &str, whois: bool| {
        format!(
            "[paths]\ndb = \"{d}/db\"\nblobs = \"{d}/b\"\nclients_conf = \"{d}/c\"\n[listen]\ncaddy_gid = 0\n\
             {w}[server]\nrp_id = \"vault.example.com\"\nowner_login = \"a@example.com\"\n\
             [webauthn]\nweb_origin = \"https://vault.example.com\"\n{extra}",
            d = dir.path().display(),
            w = if whois {
                "[whois]\nshim_uid = 1\nself_ip = \"100.64.0.10\"\n"
            } else {
                ""
            },
        )
    };
    let c = Config::from_toml(&base("", true)).unwrap();
    assert!(!c.policy.present);
    assert!(c.has_whois());
    assert!(Config::from_toml(&base("", false)).is_err());
    let c = Config::from_toml(&base("[policy.gate]\nmode = \"none\"\n", false)).unwrap();
    assert_eq!(c.policy.gate_mode, GateMode::None);
    assert!(c.policy.present);
    // Unknown and out-of-range policy keys fail the start, naming the key.
    let e = Config::from_toml(&base("[policy.recovery]\ncooldown = \"5m\"\n", true)).unwrap_err();
    assert!(e.to_string().contains("recovery.cooldown"), "{e}");
    assert!(Config::from_toml(&base("[policy.nope]\nx = 1\n", true)).is_err());
    // Gate tailscale logins default to the owner login.
    let c = Config::from_toml(&base("", true)).unwrap();
    assert_eq!(c.gate_logins(), vec!["a@example.com".to_owned()]);
    let c = Config::from_toml(&base(
        "[policy.gate.tailscale]\nlogins = [\"a@example.com\", \"b@example.com\"]\n",
        true,
    ))
    .unwrap();
    assert_eq!(c.gate_logins().len(), 2);
}

#[tokio::test]
async fn second_login_passes_the_tailscale_gate_when_listed() {
    let _g = lock().await;
    let mut app = TestApp::new().await;
    // COWORKER is a different login on a listed-looking node: refused by the default gate.
    app.req(Method::GET, "/v1/meta")
        .from(&COWORKER)
        .send()
        .await
        .assert_error(403, "gate_denied");
    // COWORKER's node is in clients.conf; only its login is refused.
    let clients = default_clients();
    app.state.gate = Arc::new(
        Gate::with_clients(
            app.whois.clone(),
            OWNER.into(),
            Some(clients),
            app.clock.clone(),
        )
        .with_logins(vec![OWNER.into(), COWORKER.login.into()]),
    );
    app.api = pvault_server::app::api_router(app.state.clone());
    app.req(Method::GET, "/v1/meta")
        .from(&COWORKER)
        .send()
        .await
        .assert_status(200);
}

/// Option 15: the step-up validity window, shorter and longer than core's 5 minutes.
#[tokio::test]
async fn stepup_validity_follows_the_policy() {
    let _g = lock().await;
    for (validity, ok_after, expired_after) in [
        ("1m", 60_000, 60_001),
        ("15m", 14 * 60_000, 15 * 60_000 + 1),
    ] {
        let app =
            TestApp::with_config(with_policy(&format!("[stepup]\nvalidity = \"{validity}\"")))
                .await;
        let dev = TestDevice::new(Platform::Linux);
        let acct = app.seed_account("alice", dev.device_id);
        app.seed_device(&acct, &dev);
        let msg = pvault_core::device::DeviceOpMessage::new(
            pvault_core::device::SignAlg::Ed25519,
            pvault_core::device::OpCode::AccountPolicy,
            [0; 32],
            acct.account_id,
            dev.device_id,
            pvault_core::device::OpTarget::None,
            b"{}",
        )
        .unwrap();
        for (wait, ok) in [(ok_after, true), (expired_after, false)] {
            let s = app.login(&acct, &dev, SessionKind::Mp, &PHONE);
            app.grant_stepup(&s, StepUpPurpose::Policy, None);
            let sid = s.session_id;
            let now = app.now() + wait;
            let m = msg.clone();
            let r = app.state.db.blocking(move |c| {
                pvault_server::db::run_tx(
                    c,
                    |c| {
                        pvault_server::auth::stepup::check_and_consume(
                            c, &sid, &m, false, false, now,
                        )
                    },
                    false,
                )
            });
            assert_eq!(r.is_ok(), ok, "validity {validity}, after {wait} ms");
        }
        let j = {
            let s = app.login(&acct, &dev, SessionKind::Mp, &PHONE);
            app.grant_stepup(&s, StepUpPurpose::Policy, None);
            app.req(Method::GET, "/v1/session")
                .session(&s)
                .send()
                .await
                .json()
        };
        let expect = pvault_core::policy::profile::parse_duration(validity).unwrap() as i64 * 1000;
        assert_eq!(j["stepup"]["expires_at"], app.now() + expect);
    }
}
