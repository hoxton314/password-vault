//! Audit log read and client events (api.md §7.2, §8 rows 42–43).

mod common;

use common::*;
use http::Method;
use pvault_core::encoding::VaultId;
use pvault_core::rng::OsRng;
use pvault_server::db::audit::{self, AuditEntry, Outcome};
use pvault_server::db::sessions::SessionKind;
use pvault_server::http::role::Platform;
use serde_json::{Value, json};

#[tokio::test]
async fn list_pages_own_account_only() {
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("owner");
    let (other, _, _) = app.seed_account_with_device("other");
    let (a, o, d) = (acct.account_id, other.account_id, dev.device_id);
    let now = app.now();
    app.db(move |c| {
        for i in 0..5 {
            audit::record(
                c,
                now + i,
                &AuditEntry::new("login", Outcome::Ok)
                    .account(a)
                    .device(d)
                    .detail(json!({ "n": i })),
            )?;
        }
        audit::record(c, now, &AuditEntry::new("login", Outcome::Fail).account(o))?;
        audit::record(c, now, &AuditEntry::new("gate_denied", Outcome::Denied))?;
        Ok(())
    });
    let r = app
        .req(Method::GET, "/v1/audit?limit=3")
        .session(&s)
        .send()
        .await;
    r.assert_status(200);
    let v = r.json();
    let entries = v["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["detail"]["n"], 4, "newest first");
    assert_eq!(entries[0]["device_id"], dev.device_id.to_b64url());
    assert_eq!(entries[0]["event"], "login");
    assert_eq!(entries[0]["outcome"], "ok");
    for k in ["id", "ts", "node_name", "webauthn_origin"] {
        assert!(entries[0].get(k).is_some(), "{k}");
    }
    let next = v["next_before"].as_i64().unwrap();
    let r = app
        .req(Method::GET, &format!("/v1/audit?before={next}&limit=3"))
        .session(&s)
        .send()
        .await;
    let v = r.json();
    assert_eq!(v["entries"].as_array().unwrap().len(), 2);
    assert_eq!(v["next_before"], Value::Null);
    // Default limit; never another account's rows.
    let all = app
        .req(Method::GET, "/v1/audit")
        .session(&s)
        .send()
        .await
        .json();
    assert_eq!(all["entries"].as_array().unwrap().len(), 5);

    for q in ["limit=0", "limit=201", "before=0", "limit=x", "foo=1"] {
        app.req(Method::GET, &format!("/v1/audit?{q}"))
            .session(&s)
            .send()
            .await
            .assert_error(400, "bad_request");
    }
    // Native only.
    for (platform, kind) in [
        (Platform::Extension, SessionKind::Mp),
        (Platform::Web, SessionKind::Web),
    ] {
        let dev = TestDevice::new(platform);
        app.seed_device(&acct, &dev);
        let s = app.login(&acct, &dev, kind, &PHONE);
        app.req(Method::GET, "/v1/audit")
            .session(&s)
            .send()
            .await
            .assert_error(403, "native_app_required");
    }
    app.req(Method::GET, "/v1/audit")
        .send()
        .await
        .assert_error(401, "unauthenticated");
}

fn seed_vault(app: &TestApp, account: pvault_core::encoding::AccountId) -> VaultId {
    let v = VaultId::random(&mut OsRng).unwrap();
    let now = app.now();
    app.db(move |c| {
        c.execute(
            "INSERT INTO vaults (vault_id, created_by, created_at, vault_key_epoch, head_seq)
             VALUES (?1, ?2, ?3, 1, 1)",
            rusqlite::params![&v.as_bytes()[..], &account.as_bytes()[..], now],
        )?;
        c.execute(
            "INSERT INTO vault_grants (vault_id, account_id, role, vault_key_epoch, grant, created_at)
             VALUES (?1, ?2, 'owner', 1, zeroblob(1168), ?3)",
            rusqlite::params![&v.as_bytes()[..], &account.as_bytes()[..], now],
        )?;
        Ok(())
    });
    v
}

#[tokio::test]
async fn client_events() {
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("owner");
    let vault = seed_vault(&app, acct.account_id);
    let post = |s: &TestSession, body: Value| {
        app.req(Method::POST, "/v1/audit/client-events")
            .session(s)
            .json(&body)
            .send()
    };
    let all = json!({ "events": [
        { "kind": "export_performed" },
        { "kind": "import_completed", "counts": { "count": 12 } },
        { "kind": "kit_self_test", "counts": { "ok": true } },
        { "kind": "reanchor", "counts": { "vault_id": vault.to_b64url(), "from_seq": 4, "to_seq": 9 } },
        { "kind": "agent_session_started" },
        { "kind": "agent_session_ended", "counts": { "fills": 3, "approvals": 2, "denials": 1, "tainted": 0 } },
    ]});
    post(&s, all).await.assert_status(204);
    let rows = app.db(move |c| audit::list(c, &acct.account_id, None, 50));
    assert_eq!(rows.len(), 6);
    for r in &rows {
        let d: Value = serde_json::from_str(&r.detail).unwrap();
        assert_eq!(d["source"], "device", "labelled as reported by the device");
        assert_eq!(r.device_id, Some(dev.device_id));
        assert_eq!(r.node_name.as_deref(), Some(PHONE.name));
    }
    assert_eq!(rows[5].event, "export_performed");
    let imp: Value = serde_json::from_str(&rows[4].detail).unwrap();
    assert_eq!(imp["count"], 12);
    // reanchor also became an account event.
    let ev = app.db(move |c| pvault_server::db::events::list_after(c, &acct.account_id, 0, 10));
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].kind, "reanchor");
    let d: Value = serde_json::from_str(&ev[0].detail).unwrap();
    assert_eq!(d["vault_id"], vault.to_b64url());
    assert_eq!(d["to_seq"], 9);

    // Bad requests.
    let unknown_vault = VaultId::random(&mut OsRng).unwrap().to_b64url();
    for (body, status, code) in [
        (json!({ "events": [] }), 400, "bad_request"),
        (
            json!({ "events": [{ "kind": "login" }] }),
            400,
            "bad_request",
        ),
        (
            json!({ "events": [{ "kind": "import_completed" }] }),
            400,
            "bad_request",
        ),
        (
            json!({ "events": [{ "kind": "import_completed", "counts": { "count": 1, "x": 2 } }] }),
            400,
            "bad_request",
        ),
        (
            json!({ "events": [{ "kind": "export_performed", "item_id": "x" }] }),
            400,
            "bad_request",
        ),
        (
            json!({ "events": (0..33).map(|_| json!({ "kind": "export_performed" })).collect::<Vec<_>>() }),
            400,
            "bad_request",
        ),
        (
            json!({ "events": [{ "kind": "reanchor", "counts": { "vault_id": unknown_vault, "from_seq": 1, "to_seq": 2 } }] }),
            404,
            "not_found",
        ),
    ] {
        post(&s, body).await.assert_error(status, code);
    }
    // A failed batch writes nothing.
    let n = app
        .db(move |c| audit::list(c, &acct.account_id, None, 50))
        .len();
    assert_eq!(n, 6);

    // Extension: rotation events only. Web: nothing.
    let ext = TestDevice::new(Platform::Extension);
    app.seed_device(&acct, &ext);
    let es = app.login(&acct, &ext, SessionKind::Mp, &PHONE);
    post(
        &es,
        json!({ "events": [{ "kind": "agent_session_started" }] }),
    )
    .await
    .assert_status(204);
    let r = post(
        &es,
        json!({ "events": [{ "kind": "agent_session_started" }, { "kind": "export_performed" }] }),
    )
    .await;
    r.assert_error(403, "native_app_required");
    assert_eq!(r.json()["error"]["details"]["role"], "extension");
    let web = TestDevice::new(Platform::Web);
    app.seed_device(&acct, &web);
    let ws = app.login(&acct, &web, SessionKind::Web, &PHONE);
    post(
        &ws,
        json!({ "events": [{ "kind": "agent_session_started" }] }),
    )
    .await
    .assert_error(403, "native_app_required");
    // CSRF.
    app.req(Method::POST, "/v1/audit/client-events")
        .session(&s)
        .no_csrf()
        .json(&json!({ "events": [{ "kind": "export_performed" }] }))
        .send()
        .await
        .assert_error(403, "csrf");
}

#[tokio::test]
async fn retention_keeps_two_years() {
    let app = TestApp::new().await;
    let now = app.now();
    app.db(move |c| {
        audit::record(c, now, &AuditEntry::new("signup", Outcome::Ok))?;
        audit::record(c, now + 86_400_000, &AuditEntry::new("login", Outcome::Ok))?;
        Ok(())
    });
    app.advance(730 * 86_400_000 + 1);
    pvault_server::routes::misc::audit::daily(app.state.clone()).await;
    let left: Vec<String> = app.db(|c| {
        let mut st = c.prepare("SELECT event FROM audit_log ORDER BY id")?;
        Ok(st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?)
    });
    assert_eq!(left, ["login"]);
    assert_eq!(app.db(audit::verify_chain), None);
}

/// Review finding 9: pruning goes by id (a row with an older `ts` after a newer one doesn't punch a
/// hole in the chain), the newest row always stays, and the daily pass checks the chain and alerts
/// once per broken link.
#[tokio::test]
async fn maintenance_prunes_by_id_and_alerts_on_a_broken_chain() {
    use pvault_server::routes::misc::audit::maintain;
    let app = TestApp::new().await;
    let now = app.now();
    const DAY: i64 = 86_400_000;
    app.db(move |c| {
        audit::record(c, now, &AuditEntry::new("a", Outcome::Ok))?;
        audit::record(c, now + 10 * DAY, &AuditEntry::new("b", Outcome::Ok))?;
        // The clock went back: an old ts after a newer row.
        audit::record(c, now - DAY, &AuditEntry::new("c", Outcome::Ok))?;
        audit::record(c, now + 20 * DAY, &AuditEntry::new("d", Outcome::Ok))?;
        Ok(())
    });
    let events = |app: &TestApp| -> Vec<String> {
        app.db(|c| {
            let mut st = c.prepare("SELECT event FROM audit_log ORDER BY id")?;
            Ok(st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?)
        })
    };
    // Two years after `b`: `a` goes; `c` (older ts, later id) stays with `b`'s suffix, so no hole.
    let t = now + 10 * DAY + 730 * DAY - 1;
    let m = app.db(move |c| maintain(c, t));
    assert_eq!((m.broken_at, m.pruned), (None, 1));
    assert_eq!(events(&app), ["b", "c", "d"]);
    assert_eq!(app.db(audit::verify_chain), None);
    // Far later: everything but the newest row goes.
    let m = app.db(move |c| maintain(c, now + 10_000 * DAY));
    assert_eq!(m.pruned, 2);
    assert_eq!(events(&app), ["d"]);

    // Tamper with a middle row: alerted once.
    app.db(move |c| {
        for e in ["e", "f", "g"] {
            audit::record(c, now + 10_000 * DAY, &AuditEntry::new(e, Outcome::Ok))?;
        }
        c.execute(
            "UPDATE audit_log SET detail = '{\"x\":1}' WHERE event = 'f'",
            [],
        )?;
        Ok(())
    });
    let m = app.db(move |c| maintain(c, now + 10_000 * DAY));
    assert!(m.broken_at.is_some() && m.alerted);
    let m = app.db(move |c| maintain(c, now + 10_000 * DAY));
    assert!(m.broken_at.is_some() && !m.alerted);
    let pushes: i64 = app.db(|c| {
        Ok(c.query_row(
            "SELECT COUNT(*) FROM push_outbox WHERE title LIKE '%audit log altered%'",
            [],
            |r| r.get(0),
        )?)
    });
    assert_eq!(pushes, 1);
}

/// D101 (review L2): row 70a `GET /v1/account/events?kind=&target=` lists only the caller's own
/// account's events of that kind for that target, newest first, at most 16; a bad `kind` or
/// `target` is `400 bad_request` naming the field.
#[tokio::test]
async fn events_for_a_target_are_the_callers_own_newest_sixteen() {
    use pvault_core::encoding::encode_b64url;
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("owner");
    let (other, other_dev, other_s) = app.seed_account_with_device("other");
    let (a, o) = (acct.account_id, other.account_id);
    let (d, od) = (dev.device_id, other_dev.device_id);
    let target = vec![0x42u8; 40];
    let t = target.clone();
    let now = app.now();
    app.db(move |c| {
        let put = |id: u8, account: &[u8], dev: &[u8], kind: &str, target: &[u8], at: i64| {
            c.execute(
                "INSERT INTO evidence_events
                     (event_id, account_id, kind, target, at, device_id, purpose, nonce, assertion)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'key_remove', NULL, '{}')",
                rusqlite::params![&[id; 16][..], account, kind, target, at, dev],
            )
        };
        let (a, d, o, od) = (a.as_bytes(), d.as_bytes(), o.as_bytes(), od.as_bytes());
        // 20 of the owner's removals of `target`, at now+1 … now+20.
        for i in 1..=20u8 {
            put(i, a, d, "key_remove", &t, now + i64::from(i))?;
        }
        // Another kind, another target, another account.
        put(0x80, a, d, "keyless_downgrade", &t, now)?;
        put(0x81, a, d, "key_remove", &[0x43; 40], now)?;
        put(0x82, o, od, "key_remove", &t, now + 50)?;
        Ok(())
    });
    let get = |s: &TestSession, q: String| {
        app.req(Method::GET, &format!("/v1/account/events?{q}"))
            .session(s)
            .send()
    };
    let ids = |v: Value| -> Vec<String> {
        v["event_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_owned())
            .collect()
    };
    let id = |n: u8| encode_b64url(&[n; 16]);
    let tb = encode_b64url(&target);
    let r = get(&s, format!("kind=key_remove&target={tb}")).await;
    r.assert_status(200);
    let want: Vec<String> = (5..=20u8).rev().map(id).collect();
    assert_eq!(ids(r.json()), want, "the newest 16, newest first, own only");
    let r = get(&s, format!("kind=keyless_downgrade&target={tb}")).await;
    assert_eq!(ids(r.json()), [id(0x80)]);
    // The other account sees its own event only.
    let r = get(&other_s, format!("kind=key_remove&target={tb}")).await;
    assert_eq!(ids(r.json()), [id(0x82)]);
    // Nothing for another target.
    let r = get(
        &s,
        format!("kind=key_remove&target={}", encode_b64url(&[9; 8])),
    )
    .await;
    assert!(ids(r.json()).is_empty());
    // Bad kind: one without a credential target, an unknown one.
    for k in ["policy_step_up", "key_add", "x"] {
        let r = get(&s, format!("kind={k}&target={tb}")).await;
        r.assert_error(400, "bad_request");
        assert_eq!(r.json()["error"]["details"]["field"], "kind", "{k}");
    }
    // Bad target: empty, not base64url, over 1023 bytes; 1023 bytes is fine.
    let long = encode_b64url(&[1u8; 1024]);
    for t in [String::new(), "%21%21".to_owned(), long] {
        let r = get(&s, format!("kind=key_remove&target={t}")).await;
        r.assert_error(400, "bad_request");
        assert_eq!(r.json()["error"]["details"]["field"], "target");
    }
    let max = encode_b64url(&[1u8; 1023]);
    get(&s, format!("kind=key_remove&target={max}"))
        .await
        .assert_status(200);
    // A missing or an unknown parameter.
    for q in [
        "kind=key_remove".to_owned(),
        format!("target={tb}"),
        format!("kind=key_remove&target={tb}&x=1"),
    ] {
        get(&s, q).await.assert_error(400, "bad_request");
    }
}
