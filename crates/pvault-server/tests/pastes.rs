//! Pastes (api.md §18.1–§18.4, §18.7, §18.8, data-model §18) through the real router: the paste-root
//! grant, every route's checks, errors and limits, session kinds, one-time takes, GC and `meta`.
//!
//! Records and blobs are synthetic byte strings of valid shapes (the server never decrypts).

mod common;

use common::*;
use http::Method;
use pvault_core::attachment::blob_len;
use pvault_core::encoding::{DeviceId, encode_b64url};
use pvault_core::paste::PasteId;
use pvault_core::rng::OsRng;
use pvault_server::db::sessions::SessionKind;
use pvault_server::http::role::Platform;
use pvault_server::routes::pastes::gc;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const MIN: i64 = 60_000;
const DAY: i64 = 24 * 60 * MIN;
const MIB: u64 = 1 << 20;
const PART: usize = 8 << 20;

fn b64(b: &[u8]) -> String {
    encode_b64url(b)
}

fn new_id() -> PasteId {
    PasteId::random(&mut OsRng).unwrap()
}

/// A record of `len` bytes (format byte first).
fn record(len: usize) -> Vec<u8> {
    let mut r: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    r[0] = 1;
    r
}

/// A blob-shaped byte string of a canonical length.
fn fake_blob(plaintext_len: u64) -> Vec<u8> {
    let n = blob_len(plaintext_len).unwrap() as usize;
    let mut b: Vec<u8> = (0..n).map(|i| (i % 253) as u8).collect();
    b[..4].copy_from_slice(b"PVA1");
    b[4] = 1;
    b
}

struct W {
    app: TestApp,
    acct: TestAccount,
    dev: TestDevice,
    s: TestSession,
}

impl W {
    async fn new() -> Self {
        Self::with(TestApp::new().await).await
    }

    async fn with(app: TestApp) -> Self {
        let (acct, dev, s) = app.seed_account_with_device("owner");
        let w = Self { app, acct, dev, s };
        w.put_root(&w.s, 1, 1).await.assert_status(204);
        w
    }

    async fn put_root(&self, s: &TestSession, user_epoch: u32, root_epoch: u32) -> TestResponse {
        self.app
            .req(Method::PUT, "/v1/paste-root")
            .session(s)
            .idem(&idem_key())
            .json(&json!({
                "user_key_epoch": user_epoch,
                "paste_root_epoch": root_epoch,
                "grant": b64(&[root_epoch as u8; 1168]),
                "sig": b64(&[9; 64]),
            }))
            .send()
            .await
    }

    fn body(&self, id: PasteId) -> Value {
        json!({
            "paste_id": id,
            "paste_root_epoch": 1,
            "client_created_at": self.app.now(),
            "expires_at": self.app.now() + 7 * DAY,
            "burn": false,
            "pinned": false,
            "record": b64(&record(400)),
        })
    }

    async fn create_raw(&self, s: &TestSession, body: &Value) -> TestResponse {
        self.app
            .req(Method::POST, "/v1/pastes")
            .session(s)
            .idem(&idem_key())
            .json(body)
            .send()
            .await
    }

    async fn text(&self, s: &TestSession, burn: bool) -> PasteId {
        let id = new_id();
        let mut b = self.body(id);
        b["burn"] = json!(burn);
        let r = self.create_raw(s, &b).await;
        r.assert_status(201);
        assert!(r.json()["header"]["created_at"].is_number());
        id
    }

    async fn part(&self, s: &TestSession, id: PasteId, n: usize, bytes: &[u8]) -> TestResponse {
        self.app
            .req(Method::PUT, &format!("/v1/pastes/{id}/parts/{n}"))
            .session(s)
            .header("content-type", "application/octet-stream")
            .body(bytes.to_vec())
            .send()
            .await
    }

    async fn complete(&self, s: &TestSession, id: PasteId, hash: &[u8]) -> TestResponse {
        self.app
            .req(Method::POST, &format!("/v1/pastes/{id}/complete"))
            .session(s)
            .json(&json!({ "blob_hash": b64(hash) }))
            .send()
            .await
    }

    /// A complete file paste; returns its id and blob.
    async fn file(&self, s: &TestSession, burn: bool, plain: u64) -> (PasteId, Vec<u8>) {
        let id = new_id();
        let blob = fake_blob(plain);
        let mut b = self.body(id);
        b["burn"] = json!(burn);
        b["blob_size"] = json!(blob.len());
        let r = self.create_raw(s, &b).await;
        r.assert_status(201);
        assert_eq!(r.json()["received"], 0);
        assert!(r.json()["header"]["created_at"].is_null());
        for (n, chunk) in blob.chunks(PART).enumerate() {
            self.part(s, id, n, chunk).await.assert_status(200);
        }
        let r = self.complete(s, id, &Sha256::digest(&blob)).await;
        r.assert_status(200);
        assert!(r.json()["header"]["created_at"].is_number());
        (id, blob)
    }

    async fn get(&self, s: &TestSession, path: &str) -> TestResponse {
        self.app.req(Method::GET, path).session(s).send().await
    }

    async fn list(&self, s: &TestSession) -> Value {
        let r = self.get(s, "/v1/pastes").await;
        r.assert_status(200);
        r.json()
    }

    fn device(&self, platform: Platform) -> TestDevice {
        let d = TestDevice::new(platform);
        self.app.seed_device(&self.acct, &d);
        d
    }

    fn session(&self, d: &TestDevice, kind: SessionKind) -> TestSession {
        self.app.login(&self.acct, d, kind, &PHONE)
    }

    /// Moves the clock and keeps every session's token valid (as a client refreshing would).
    fn advance(&self, ms: i64) {
        self.app.advance(ms);
        self.app.db(|c| {
            c.execute(
                "UPDATE sessions SET token_expires_at = absolute_expires_at",
                [],
            )?;
            Ok(())
        });
    }

    fn count(&self, sql: &'static str) -> i64 {
        self.app
            .db(move |c| Ok(c.query_row(sql, [], |r| r.get(0))?))
    }
}

fn ids(list: &Value) -> Vec<String> {
    list["pastes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["paste_id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn paste_root_create_regrant_reset() {
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("owner");
    let w = W { app, acct, dev, s };
    w.get(&w.s, "/v1/paste-root")
        .await
        .assert_error(404, "not_found");
    // Idempotency-Key is required.
    w.app
        .req(Method::PUT, "/v1/paste-root")
        .session(&w.s)
        .json(&json!({}))
        .send()
        .await
        .assert_error(400, "bad_request");
    // Shapes.
    let r = w
        .app
        .req(Method::PUT, "/v1/paste-root")
        .session(&w.s)
        .idem(&idem_key())
        .json(&json!({ "user_key_epoch": 1, "paste_root_epoch": 1,
                       "grant": b64(&[1; 1167]), "sig": b64(&[9; 64]) }))
        .send()
        .await;
    r.assert_error(400, "bad_request");
    // Creation may name any epoch up to MAX_EPOCH_JUMP (a device's HWM + 1 after a restore to
    // before any root), never more and never u32::MAX; user_key_epoch must be the account's.
    w.put_root(&w.s, 1, 65_537)
        .await
        .assert_error(400, "bad_request");
    w.put_root(&w.s, 1, u32::MAX)
        .await
        .assert_error(400, "bad_request");
    w.put_root(&w.s, 2, 1)
        .await
        .assert_error(400, "bad_request");
    w.put_root(&w.s, 1, 1).await.assert_status(204);
    let r = w.get(&w.s, "/v1/paste-root").await;
    r.assert_status(200);
    let g = r.json();
    assert_eq!(
        (g["user_key_epoch"].as_u64(), g["paste_root_epoch"].as_u64()),
        (Some(1), Some(1))
    );
    assert_eq!(g["grant"], b64(&[1; 1168]));
    assert_eq!(g["sig"], b64(&[9; 64]));
    // A second create loses.
    let r = w.put_root(&w.s, 1, 1).await;
    r.assert_error(409, "paste_root_exists");
    assert_eq!(r.json()["error"]["details"]["paste_root_epoch"], 1);
    // Re-grant after a user key rotation: same root epoch, higher user epoch.
    let a = w.acct.account_id;
    w.app.db(move |c| {
        c.execute(
            "UPDATE accounts SET user_key_epoch = 2 WHERE account_id = ?1",
            [&a.as_bytes()[..]],
        )?;
        Ok(())
    });
    w.put_root(&w.s, 2, 1).await.assert_status(204);
    w.put_root(&w.s, 2, 1)
        .await
        .assert_error(409, "paste_root_exists");
    // Reset: a higher root epoch deletes every paste (rows and files) in the same transaction.
    let body = |id| {
        let mut b = w.body(id);
        b["paste_root_epoch"] = json!(1);
        b
    };
    w.create_raw(&w.s, &body(new_id())).await.assert_status(201);
    let (fid, _) = w.file(&w.s, false, 70_000).await;
    let blob_path = w.app.state.paste_blobs.final_path(fid.as_bytes());
    assert!(blob_path.exists());
    let seq_before = w.list(&w.s).await["seq"].as_u64().unwrap();
    w.put_root(&w.s, 2, 2).await.assert_status(204);
    let l = w.list(&w.s).await;
    assert!(ids(&l).is_empty());
    assert!(l["seq"].as_u64().unwrap() > seq_before);
    assert!(!blob_path.exists());
    assert_eq!(w.count("SELECT COUNT(*) FROM pastes"), 0);
    // Old-epoch creates are refused now.
    let r = w.create_raw(&w.s, &body(new_id())).await;
    r.assert_error(409, "paste_root_epoch");
    assert_eq!(r.json()["error"]["details"]["paste_root_epoch"], 2);
    // Audit: paste_root_set ×3 (create, re-grant, reset) and paste_reset with the count.
    assert_eq!(
        w.count("SELECT COUNT(*) FROM audit_log WHERE event = 'paste_root_set'"),
        3
    );
    let detail: String = w.app.db(|c| {
        Ok(c.query_row(
            "SELECT detail FROM audit_log WHERE event = 'paste_reset'",
            [],
            |r| r.get(0),
        )?)
    });
    assert_eq!(
        serde_json::from_str::<Value>(&detail).unwrap()["deleted"],
        2
    );
}

#[tokio::test]
async fn create_checks_and_errors() {
    let w = W::new().await;
    let now = w.app.now();
    let base = w.body(new_id());
    let with = |k: &str, v: Value| {
        let mut b = base.clone();
        b["paste_id"] = json!(new_id());
        b[k] = v;
        b
    };
    // Idempotency-Key required.
    w.app
        .req(Method::POST, "/v1/pastes")
        .session(&w.s)
        .json(&base)
        .send()
        .await
        .assert_error(400, "bad_request");
    // Root epoch.
    w.create_raw(&w.s, &with("paste_root_epoch", json!(2)))
        .await
        .assert_error(409, "paste_root_epoch");
    // Sender clock ±24 h.
    for t in [now - DAY - 1, now + DAY + 1] {
        w.create_raw(&w.s, &with("client_created_at", json!(t)))
            .await
            .assert_error(400, "bad_request");
    }
    w.create_raw(&w.s, &with("client_created_at", json!(now - DAY)))
        .await
        .assert_status(201);
    // expires_at: ≥ now + 60 s, ≤ now + 366 days (Strict's `paste.max_lifetime`).
    for e in [now + MIN - 1, now + 366 * DAY + 1, now - 1] {
        w.create_raw(&w.s, &with("expires_at", json!(e)))
            .await
            .assert_error(400, "bad_request");
    }
    for e in [json!(now + MIN), json!(now + 366 * DAY)] {
        let r = w.create_raw(&w.s, &with("expires_at", e.clone())).await;
        r.assert_status(201);
        assert_eq!(r.json()["header"]["expires_at"], e);
    }
    // D90 (2): with a finite cap, null / absent (never) is refused with its own reason.
    let mut b = base.clone();
    b["paste_id"] = json!(new_id());
    b.as_object_mut().unwrap().remove("expires_at");
    for body in [with("expires_at", Value::Null), b] {
        let r = w.create_raw(&w.s, &body).await;
        r.assert_error(400, "bad_request");
        let d = &r.json()["error"]["details"];
        assert_eq!(d["reason"], "paste_lifetime_cap");
        assert_eq!(d["max_lifetime_s"], 366 * 86_400);
    }
    // Record length: 1 + 72 + ≥ 296 and ≤ 1 MiB + 1 KiB.
    w.create_raw(&w.s, &with("record", json!(b64(&record(368)))))
        .await
        .assert_error(400, "bad_request");
    w.create_raw(&w.s, &with("record", json!(b64(&record(369)))))
        .await
        .assert_status(201);
    let r = w
        .create_raw(&w.s, &with("record", json!(b64(&record((1 << 20) + 1025)))))
        .await;
    r.assert_error(413, "too_large");
    assert_eq!(r.json()["error"]["details"]["limit"], "paste_record");
    let r = w
        .create_raw(&w.s, &with("record", json!(b64(&record((1 << 20) + 1024)))))
        .await;
    r.assert_status(201);
    assert_eq!(r.json()["header"]["record_size"], (1 << 20) + 1024);
    // blob_size: a canonical blob length of a file ≤ max_file_bytes (default 100 MiB).
    w.create_raw(&w.s, &with("blob_size", json!(39)))
        .await
        .assert_error(400, "bad_request");
    let r = w
        .create_raw(
            &w.s,
            &with("blob_size", json!(blob_len(100 * MIB + 1).unwrap())),
        )
        .await;
    r.assert_error(413, "too_large");
    assert_eq!(r.json()["error"]["details"]["limit"], "paste_file");
    w.create_raw(
        &w.s,
        &with("blob_size", json!(blob_len(100 * MIB).unwrap())),
    )
    .await
    .assert_status(201);
    // Target: a non-revoked device of the account.
    let other = w.device(Platform::Android);
    let r = w
        .create_raw(&w.s, &with("target_device_id", json!(other.device_id)))
        .await;
    r.assert_status(201);
    assert_eq!(
        r.json()["header"]["target_device_id"],
        json!(other.device_id)
    );
    assert_eq!(
        r.json()["header"]["sender_device_id"],
        json!(w.dev.device_id)
    );
    w.create_raw(
        &w.s,
        &with(
            "target_device_id",
            json!(DeviceId::random(&mut OsRng).unwrap()),
        ),
    )
    .await
    .assert_error(400, "bad_request");
    let did = other.device_id;
    w.app.db(move |c| {
        c.execute(
            "UPDATE devices SET revoked_at = 1, revoke_reason = 'user' WHERE device_id = ?1",
            [&did.as_bytes()[..]],
        )?;
        Ok(())
    });
    w.create_raw(&w.s, &with("target_device_id", json!(did)))
        .await
        .assert_error(400, "bad_request");
    // Unknown fields are refused; sender_device_id isn't a field.
    w.create_raw(&w.s, &with("sender_device_id", json!(w.dev.device_id)))
        .await
        .assert_error(400, "bad_request");
    // Resume: the same id and fields → 200 with the current state; other fields → 409.
    let id = new_id();
    let mut b = w.body(id);
    b["blob_size"] = json!(blob_len(1000).unwrap());
    w.create_raw(&w.s, &b).await.assert_status(201);
    let r = w.create_raw(&w.s, &b).await;
    r.assert_status(200);
    assert_eq!(r.json()["received"], 0);
    b["pinned"] = json!(true);
    w.create_raw(&w.s, &b)
        .await
        .assert_error(409, "upload_conflict");
    // Another account's id is a different upload too (and leaks nothing else).
    let tid = w.text(&w.s, false).await;
    let other = TestDevice::new(Platform::Linux);
    let acct2 = w.app.seed_account("other", other.device_id);
    w.app.seed_device(&acct2, &other);
    let s2 = w.app.login(&acct2, &other, SessionKind::Mp, &PHONE);
    let mut b = w.body(tid);
    b["paste_root_epoch"] = json!(1);
    w.create_raw(&s2, &b)
        .await
        .assert_error(409, "upload_conflict");
}

/// D90 (2): only `paste.max_lifetime = "never"` allows a paste that never expires (create and
/// update), and then no finite lifetime is too long; `GET /v1/meta` says which cap applies.
#[tokio::test]
async fn never_expiring_pastes_only_without_a_cap() {
    let w = W::new().await;
    let meta = w.get(&w.s, "/v1/meta").await;
    assert_eq!(meta.json()["paste_max_lifetime_s"], 366 * 86_400);

    let app = TestApp::with_config(|c| c.policy.paste_max_lifetime_s = None).await;
    let w = W::with(app).await;
    assert!(w.get(&w.s, "/v1/meta").await.json()["paste_max_lifetime_s"].is_null());
    let mut b = w.body(new_id());
    b["expires_at"] = Value::Null;
    let r = w.create_raw(&w.s, &b).await;
    r.assert_status(201);
    assert!(r.json()["header"]["expires_at"].is_null());
    let mut b = w.body(new_id());
    b["expires_at"] = json!(w.app.now() + 3000 * DAY);
    w.create_raw(&w.s, &b).await.assert_status(201);
    let a = w.text(&w.s, false).await;
    let r = w
        .app
        .req(Method::PATCH, &format!("/v1/pastes/{a}"))
        .session(&w.s)
        .json(&json!({ "expires_at": null }))
        .send()
        .await;
    r.assert_status(200);
    assert!(r.json()["header"]["expires_at"].is_null());
}

/// D90 addendum: a paste kept "forever" before a finite cap was set expires at created + cap (the
/// next GC pass sets it, and clients see it in the list); one already older than the cap goes at once.
#[tokio::test]
async fn never_expiring_pastes_get_the_cap_when_one_is_set() {
    let w = W::new().await;
    let cap_s = 366 * 86_400;
    let seq0 = w.list(&w.s).await["seq"].as_u64().unwrap();
    let (a, d, now) = (w.acct.account_id, w.dev.device_id, w.app.now());
    let young = now - 10 * DAY;
    let old = now - 400 * DAY;
    w.app.db(move |c| {
        for (i, created) in [(1u8, young), (2u8, old)] {
            c.execute(
                "INSERT INTO pastes (paste_id, account_id, sender_device_id, sender_session_id,
                     paste_root_epoch, client_created_at, created_at, burn, pinned, record, state,
                     updated_at)
                 VALUES (?1, ?2, ?3, ?3, 1, ?4, ?4, 0, 0, x'00', 'complete', ?4)",
                rusqlite::params![&[i; 16][..], &a.as_bytes()[..], &d.as_bytes()[..], created],
            )?;
        }
        Ok(())
    });
    // Without a cap nothing changes.
    gc::startup(&w.app.state.db, &w.app.state.paste_blobs, now, None).unwrap();
    assert_eq!(
        w.count("SELECT COUNT(*) FROM pastes WHERE expires_at IS NULL"),
        2
    );
    gc::startup(&w.app.state.db, &w.app.state.paste_blobs, now, Some(cap_s)).unwrap();
    assert_eq!(
        w.count("SELECT COUNT(*) FROM pastes"),
        1,
        "the older one is gone"
    );
    let want = young + cap_s * 1000;
    let list = w.list(&w.s).await;
    assert_eq!(list["pastes"][0]["expires_at"], json!(want));
    assert!(list["seq"].as_u64().unwrap() > seq0, "clients are told");
    // It then expires like any other paste.
    gc::startup(&w.app.state.db, &w.app.state.paste_blobs, want, Some(cap_s)).unwrap();
    assert_eq!(w.count("SELECT COUNT(*) FROM pastes"), 0);
}

#[tokio::test]
async fn account_limits() {
    let app = TestApp::with_config(|c| {
        c.paste.max_live = 100;
        c.paste.account_bytes = 1 << 30;
        c.paste.max_file_bytes = 256 * MIB;
    })
    .await;
    let w = W::with(app).await;
    // Bytes: records + blobs of every state count.
    let big = blob_len(256 * MIB).unwrap();
    for _ in 0..3 {
        let mut b = w.body(new_id());
        b["blob_size"] = json!(big);
        w.create_raw(&w.s, &b).await.assert_status(201);
    }
    let mut b = w.body(new_id());
    b["blob_size"] = json!(big);
    let r = w.create_raw(&w.s, &b).await;
    r.assert_error(413, "too_large");
    assert_eq!(r.json()["error"]["details"]["limit"], "paste_bytes");
    // Count: any state, up to max_live.
    let (a, d, now) = (w.acct.account_id, w.dev.device_id, w.app.now());
    w.app.db(move |c| {
        for i in 0..97u8 {
            c.execute(
                "INSERT INTO pastes (paste_id, account_id, sender_device_id, sender_session_id,
                     paste_root_epoch, client_created_at, created_at, burn, pinned, record, state,
                     updated_at)
                 VALUES (?1, ?2, ?3, ?3, 1, ?4, ?4, 0, 0, x'00', 'complete', ?4)",
                rusqlite::params![&[i; 16][..], &a.as_bytes()[..], &d.as_bytes()[..], now],
            )?;
        }
        Ok(())
    });
    let r = w.create_raw(&w.s, &w.body(new_id())).await;
    r.assert_error(413, "too_large");
    assert_eq!(r.json()["error"]["details"]["limit"], "paste_count");
}

#[tokio::test]
async fn create_rate_limit() {
    let w = W::new().await;
    // 60 creates per minute per session; refused ones count too (the limit runs first).
    let mut bad = w.body(new_id());
    bad["record"] = json!(b64(&record(10)));
    for _ in 0..60 {
        w.create_raw(&w.s, &bad)
            .await
            .assert_error(400, "bad_request");
    }
    w.create_raw(&w.s, &w.body(new_id()))
        .await
        .assert_error(429, "rate_limited");
    // Another session isn't affected.
    let s2 = w.app.login(&w.acct, &w.dev, SessionKind::Mp, &PHONE);
    w.create_raw(&s2, &w.body(new_id()))
        .await
        .assert_status(201);
    w.app.advance(MIN);
    w.create_raw(&w.s, &w.body(new_id()))
        .await
        .assert_status(201);
}

#[tokio::test]
async fn config_limits_are_validated() {
    use pvault_server::config::Config;
    let d = tempfile::tempdir().unwrap();
    let base = |extra: &str| {
        format!(
            "[paths]\ndb = \"{d}/db\"\nblobs = \"{d}/blobs\"\nclients_conf = \"{d}/c\"\n\
             [listen]\ncaddy_gid = 0\n[whois]\nshim_uid = 0\nself_ip = \"100.64.0.10\"\n\
             [server]\nrp_id = \"vault.example.com\"\nowner_login = \"alice@example.com\"\n[webauthn]\nweb_origin = \"https://vault.example.com\"\n{extra}",
            d = d.path().display()
        )
    };
    // paste_blobs must not be blobs, inside it, or contain it.
    let with_dir = |p: &str| {
        base("").replacen(
            "clients_conf",
            &format!("paste_blobs = \"{}/{p}\"\nclients_conf", d.path().display()),
            1,
        )
    };
    for bad in ["blobs", "blobs/p", ""] {
        assert!(Config::from_toml(&with_dir(bad)).is_err(), "{bad:?}");
    }
    assert!(Config::from_toml(&with_dir("pb")).is_ok());
    let c = Config::from_toml(&base("")).unwrap();
    assert_eq!(c.paste.max_file_bytes, 100 * MIB);
    assert_eq!(c.paste.account_bytes, 10 << 30);
    assert_eq!(c.paste.max_live, 5000);
    assert_eq!(c.paths.paste_blobs_dir(), d.path().join("paste-blobs"));
    for bad in [
        "[paste]\nmax_file_bytes = 1048575",
        "[paste]\nmax_file_bytes = 268435457",
        "[paste]\naccount_bytes = 1073741823",
        "[paste]\naccount_bytes = 107374182401",
        "[paste]\nmax_live = 99",
        "[paste]\nmax_live = 50001",
        "[paste]\nother = 1",
    ] {
        assert!(Config::from_toml(&base(bad)).is_err(), "{bad}");
    }
    let c =
        Config::from_toml(&base("[paste]\nmax_file_bytes = 268435456\nmax_live = 100")).unwrap();
    assert_eq!((c.paste.max_file_bytes, c.paste.max_live), (256 * MIB, 100));
}

#[tokio::test]
async fn meta_has_the_file_limit() {
    let app = TestApp::with_config(|c| c.paste.max_file_bytes = 5 * MIB).await;
    let r = app.req(Method::GET, "/v1/meta").send().await;
    r.assert_status(200);
    assert_eq!(r.json()["paste_max_file_bytes"], 5 * MIB);
}

#[tokio::test]
async fn session_kinds_roles_and_csrf() {
    let w = W::new().await;
    // N (mp, unlock), E and V are all allowed.
    let unlock = w.session(&w.dev, SessionKind::Unlock);
    let ext = w.device(Platform::Extension);
    let ext_s = w.session(&ext, SessionKind::Mp);
    let web = w.device(Platform::Web);
    let web_s = w.session(&web, SessionKind::Web);
    for s in [&w.s, &unlock, &ext_s, &web_s] {
        let id = w.text(s, false).await;
        w.get(s, &format!("/v1/pastes/{id}"))
            .await
            .assert_status(200);
        w.get(s, "/v1/paste-root").await.assert_status(200);
        assert!(!w.list(s).await["pastes"].as_array().unwrap().is_empty());
    }
    // Every non-GET needs Pvault-Csrf.
    w.app
        .req(Method::POST, "/v1/pastes")
        .session(&w.s)
        .idem(&idem_key())
        .json(&w.body(new_id()))
        .no_csrf()
        .send()
        .await
        .assert_error(403, "csrf");
    // recovery: refused.
    let rdev = TestDevice::new(Platform::Linux);
    let (a, d, pk, now) = (w.acct.account_id, rdev.device_id, rdev.sign_pk, w.app.now());
    w.app.db(move |c| {
        c.execute(
            "INSERT INTO recoveries (recovery_id, account_id, state, started_at, not_before,
                 claim_until, recovery_gen, device_id, device_name, platform, sign_alg, sign_pk,
                 started_node, started_node_name, claimed_at)
             VALUES (?1, ?2, 'claimed', ?3, ?3, ?3 + 1, 1, ?4, 'new laptop', 'linux', 1, ?5,
                 'nPHONE1CNTRL', 'iphone', ?3)",
            rusqlite::params![
                &[3u8; 16][..],
                &a.as_bytes()[..],
                now,
                &d.as_bytes()[..],
                &pk[..]
            ],
        )?;
        Ok(())
    });
    let rs = w.app.login(&w.acct, &rdev, SessionKind::Recovery, &PHONE);
    w.get(&rs, "/v1/pastes")
        .await
        .assert_error(403, "forbidden");
    w.get(&rs, "/v1/paste-root")
        .await
        .assert_error(403, "forbidden");
    w.get(&rs, "/v1/paste-devices")
        .await
        .assert_error(403, "forbidden");
    w.create_raw(&rs, &w.body(new_id()))
        .await
        .assert_error(403, "forbidden");
    // needs_security_keys: refused, reads included.
    let a = w.acct.account_id;
    w.app.db(move |c| {
        c.execute(
            "UPDATE accounts SET state = 'needs_security_keys' WHERE account_id = ?1",
            [&a.as_bytes()[..]],
        )?;
        Ok(())
    });
    let r = w.get(&w.s, "/v1/pastes").await;
    r.assert_error(403, "forbidden");
    assert_eq!(
        r.json()["error"]["details"]["reason"],
        "needs_security_keys"
    );
    w.get(&w.s, "/v1/paste-devices")
        .await
        .assert_error(403, "forbidden");
    w.create_raw(&w.s, &w.body(new_id()))
        .await
        .assert_error(403, "forbidden");
}

/// api.md §18.5a (orchestrator 2026-11-23, D72 P6): `GET /v1/paste-devices` for every role (the web
/// viewer and the extension included, unlike `/v1/devices`): the non-revoked devices of the caller's
/// own account, each exactly `{device_id, name, platform}`.
#[tokio::test]
async fn paste_devices_lists_live_devices_of_the_own_account_only() {
    let w = W::new().await;
    let ext = w.device(Platform::Extension);
    let ext_s = w.session(&ext, SessionKind::Mp);
    let web = w.device(Platform::Web);
    let web_s = w.session(&web, SessionKind::Web);
    let gone = w.device(Platform::Ios);
    let g = gone.device_id;
    w.app.db(move |c| {
        c.execute(
            "UPDATE devices SET revoked_at = 1, revoke_reason = 'user' WHERE device_id = ?1",
            [&g.as_bytes()[..]],
        )?;
        Ok(())
    });
    // Another account's devices never show.
    let odev = TestDevice::new(Platform::Linux);
    let other = w.app.seed_account("other", odev.device_id);
    w.app.seed_device(&other, &odev);
    let os = w.app.login(&other, &odev, SessionKind::Mp, &PHONE);

    for s in [&w.s, &ext_s, &web_s] {
        let r = w.get(s, "/v1/paste-devices").await;
        r.assert_status(200);
        let v = r.json();
        assert_eq!(
            v.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["devices"]
        );
        let list = v["devices"].as_array().unwrap();
        let ids: Vec<&str> = list
            .iter()
            .map(|d| d["device_id"].as_str().unwrap())
            .collect();
        for want in [w.dev.device_id, ext.device_id, web.device_id] {
            assert!(ids.contains(&want.to_b64url().as_str()), "{want:?} listed");
        }
        assert!(
            !ids.contains(&gone.device_id.to_b64url().as_str()),
            "revoked: absent"
        );
        assert!(
            !ids.contains(&odev.device_id.to_b64url().as_str()),
            "another account: absent"
        );
        for d in list {
            let mut keys: Vec<&String> = d.as_object().unwrap().keys().collect();
            keys.sort();
            assert_eq!(
                keys,
                ["device_id", "name", "platform"],
                "exactly these fields: {d}"
            );
        }
        let e = list
            .iter()
            .find(|d| d["device_id"] == ext.device_id.to_b64url())
            .unwrap();
        assert_eq!(e["platform"], "extension");
    }
    let r = w.get(&os, "/v1/paste-devices").await;
    r.assert_status(200);
    assert_eq!(r.json()["devices"].as_array().unwrap().len(), 1);
    // `/v1/devices` stays native-only.
    assert_eq!(w.get(&web_s, "/v1/devices").await.status.as_u16(), 403);
    assert_eq!(w.get(&ext_s, "/v1/devices").await.status.as_u16(), 403);
}

#[tokio::test]
async fn file_upload_complete_download() {
    let w = W::new().await;
    let id = new_id();
    let blob = fake_blob(9 * MIB + 123);
    let mut b = w.body(id);
    b["blob_size"] = json!(blob.len());
    w.create_raw(&w.s, &b).await.assert_status(201);
    // Invisible while uploading.
    assert!(ids(&w.list(&w.s).await).is_empty());
    w.get(&w.s, &format!("/v1/pastes/{id}"))
        .await
        .assert_error(404, "not_found");
    // Only the sender uploads.
    let other = w.device(Platform::Linux);
    let os = w.session(&other, SessionKind::Mp);
    w.part(&os, id, 0, &blob[..PART])
        .await
        .assert_error(404, "not_found");
    // Wrong order / wrong length / content type / magic.
    w.part(&w.s, id, 1, &blob[PART..])
        .await
        .assert_error(409, "upload_conflict");
    w.part(&w.s, id, 0, &blob[..PART - 1])
        .await
        .assert_error(400, "bad_request");
    w.app
        .req(Method::PUT, &format!("/v1/pastes/{id}/parts/0"))
        .session(&w.s)
        .body(blob[..PART].to_vec())
        .send()
        .await
        .assert_error(400, "bad_request");
    let mut junk = blob[..PART].to_vec();
    junk[0] = b'X';
    w.part(&w.s, id, 0, &junk)
        .await
        .assert_error(400, "bad_request");
    let r = w.part(&w.s, id, 0, &blob[..PART]).await;
    r.assert_status(200);
    assert_eq!(r.json()["received"], PART);
    // Resume reports the progress at a part boundary.
    let r = w.create_raw(&w.s, &b).await;
    r.assert_status(200);
    assert_eq!(r.json()["received"], PART);
    // Complete before the last part → conflict; wrong hash → blob_invalid, start again.
    w.complete(&w.s, id, &[0; 32])
        .await
        .assert_error(409, "upload_conflict");
    w.part(&w.s, id, 1, &blob[PART..]).await.assert_status(200);
    let r = w.complete(&w.s, id, &[0; 32]).await;
    r.assert_error(422, "blob_invalid");
    assert_eq!(r.json()["error"]["details"]["received"], 0);
    for (n, c) in blob.chunks(PART).enumerate() {
        w.part(&w.s, id, n, c).await.assert_status(200);
    }
    let seq0 = w.list(&w.s).await["seq"].as_u64().unwrap();
    let hash = Sha256::digest(&blob);
    w.complete(&os, id, &hash)
        .await
        .assert_error(404, "not_found");
    let r = w.complete(&w.s, id, &hash).await;
    r.assert_status(200);
    let h = r.json()["header"].clone();
    assert_eq!(h["created_at"], w.app.now());
    assert_eq!(h["blob_size"], blob.len());
    assert_eq!(h["taken"], false);
    // Complete again with the same hash: idempotent.
    w.complete(&w.s, id, &hash).await.assert_status(200);
    let l = w.list(&w.s).await;
    assert_eq!(l["seq"].as_u64().unwrap(), seq0 + 1);
    assert_eq!(ids(&l), vec![id.to_b64url()]);
    assert!(l["pastes"][0].get("record").is_none());
    // Any device downloads, with Range.
    let r = w.get(&os, &format!("/v1/pastes/{id}/blob")).await;
    r.assert_status(200);
    assert_eq!(&r.body[..], &blob[..]);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(r.headers["x-content-type-options"], "nosniff");
    assert_eq!(r.headers["content-type"], "application/octet-stream");
    assert_eq!(r.headers["etag"], format!("\"{}\"", b64(&hash)));
    let r = w
        .app
        .req(Method::GET, &format!("/v1/pastes/{id}/blob"))
        .session(&w.s)
        .header("range", "bytes=10-19")
        .send()
        .await;
    r.assert_status(206);
    assert_eq!(&r.body[..], &blob[10..20]);
    let r = w
        .app
        .req(Method::GET, &format!("/v1/pastes/{id}/blob"))
        .session(&w.s)
        .header("range", &format!("bytes={}-", blob.len()))
        .send()
        .await;
    r.assert_error(416, "range_not_satisfiable");
    // A text paste has no blob.
    let t = w.text(&w.s, false).await;
    w.get(&w.s, &format!("/v1/pastes/{t}/blob"))
        .await
        .assert_error(404, "not_found");
    let r = w.get(&w.s, &format!("/v1/pastes/{t}")).await;
    r.assert_status(200);
    assert_eq!(r.json()["record"], b64(&record(400)));
}

#[tokio::test]
async fn foreign_and_unknown_ids_are_not_found() {
    let w = W::new().await;
    let (fid, _) = w.file(&w.s, false, 1000).await;
    let other = TestDevice::new(Platform::Linux);
    let acct2 = w.app.seed_account("other", other.device_id);
    w.app.seed_device(&acct2, &other);
    let s2 = w.app.login(&acct2, &other, SessionKind::Mp, &PHONE);
    for id in [fid, new_id()] {
        for (m, p) in [
            (Method::GET, format!("/v1/pastes/{id}")),
            (Method::GET, format!("/v1/pastes/{id}/blob")),
            (Method::POST, format!("/v1/pastes/{id}/take")),
            (Method::DELETE, format!("/v1/pastes/{id}")),
        ] {
            w.app
                .req(m, &p)
                .session(&s2)
                .send()
                .await
                .assert_error(404, "not_found");
        }
        w.app
            .req(Method::PATCH, &format!("/v1/pastes/{id}"))
            .session(&s2)
            .json(&json!({ "pinned": true }))
            .send()
            .await
            .assert_error(404, "not_found");
    }
    assert!(ids(&w.list(&s2).await).is_empty());
    w.get(&w.s, &format!("/v1/pastes/{fid}"))
        .await
        .assert_status(200);
}

#[tokio::test]
async fn one_time_text_take_race() {
    let w = W::new().await;
    let id = w.text(&w.s, true).await;
    let plain = w.text(&w.s, false).await;
    w.get(&w.s, &format!("/v1/pastes/{id}"))
        .await
        .assert_error(409, "paste_one_time");
    w.app
        .req(Method::POST, &format!("/v1/pastes/{plain}/take"))
        .session(&w.s)
        .send()
        .await
        .assert_error(409, "paste_not_one_time");
    // Listed (header only) until taken.
    assert!(ids(&w.list(&w.s).await).contains(&id.to_b64url()));
    let seq0 = w.list(&w.s).await["seq"].as_u64().unwrap();
    let other = w.device(Platform::Android);
    let os = w.session(&other, SessionKind::Mp);
    let path = format!("/v1/pastes/{id}/take");
    let (a, b) = tokio::join!(
        w.app.req(Method::POST, &path).session(&w.s).send(),
        w.app.req(Method::POST, &path).session(&os).send(),
    );
    let mut codes = [a.status.as_u16(), b.status.as_u16()];
    codes.sort();
    assert_eq!(codes, [200, 404], "{a:?} {b:?}");
    let ok = if a.status == 200 { a } else { b };
    assert_eq!(ok.json()["header"]["taken"], true);
    assert_eq!(ok.json()["header"]["burn"], true);
    assert_eq!(ok.json()["record"], b64(&record(400)));
    let l = w.list(&w.s).await;
    assert!(!ids(&l).contains(&id.to_b64url()));
    assert_eq!(l["seq"].as_u64().unwrap(), seq0 + 1);
    assert_eq!(w.count("SELECT COUNT(*) FROM pastes WHERE burn = 1"), 0);
    // Audit: paste_taken, with the id and no size.
    let detail: String = w.app.db(|c| {
        Ok(c.query_row(
            "SELECT detail FROM audit_log WHERE event = 'paste_taken'",
            [],
            |r| r.get(0),
        )?)
    });
    let d: Value = serde_json::from_str(&detail).unwrap();
    assert_eq!(d, json!({ "paste_id": id.to_b64url() }));
}

#[tokio::test]
async fn one_time_file_blob_only_for_the_taker() {
    let w = W::new().await;
    let (id, blob) = w.file(&w.s, true, 70_000).await;
    let blob_path = w.app.state.paste_blobs.final_path(id.as_bytes());
    let other = w.device(Platform::Android);
    let os = w.session(&other, SessionKind::Mp);
    // Not before take.
    w.get(&w.s, &format!("/v1/pastes/{id}/blob"))
        .await
        .assert_error(409, "paste_one_time");
    let r = w
        .app
        .req(Method::POST, &format!("/v1/pastes/{id}/take"))
        .session(&os)
        .send()
        .await;
    r.assert_status(200);
    assert_eq!(r.json()["header"]["blob_size"], blob.len());
    // The taking session only, for 10 min.
    let r = w.get(&os, &format!("/v1/pastes/{id}/blob")).await;
    r.assert_status(200);
    assert_eq!(&r.body[..], &blob[..]);
    w.get(&w.s, &format!("/v1/pastes/{id}/blob"))
        .await
        .assert_error(404, "not_found");
    let os2 = w.session(&other, SessionKind::Mp);
    w.get(&os2, &format!("/v1/pastes/{id}/blob"))
        .await
        .assert_error(404, "not_found");
    // Gone for everything else.
    w.app
        .req(Method::POST, &format!("/v1/pastes/{id}/take"))
        .session(&w.s)
        .send()
        .await
        .assert_error(404, "not_found");
    w.app
        .req(Method::DELETE, &format!("/v1/pastes/{id}"))
        .session(&os)
        .send()
        .await
        .assert_error(404, "not_found");
    assert!(!ids(&w.list(&w.s).await).contains(&id.to_b64url()));
    // The record is dropped from the row at take.
    assert_eq!(
        w.count("SELECT length(record) FROM pastes WHERE state = 'taken'"),
        0
    );
    w.advance(10 * MIN - 1);
    gc::gc(w.app.state.clone()).await;
    w.get(&os, &format!("/v1/pastes/{id}/blob"))
        .await
        .assert_status(200);
    w.advance(1);
    w.get(&os, &format!("/v1/pastes/{id}/blob"))
        .await
        .assert_error(404, "not_found");
    assert!(blob_path.exists());
    gc::gc(w.app.state.clone()).await;
    assert!(!blob_path.exists());
    assert_eq!(w.count("SELECT COUNT(*) FROM pastes"), 0);
}

#[tokio::test]
async fn update_and_delete() {
    let w = W::new().await;
    let a = w.text(&w.s, false).await;
    w.app.advance(1000);
    let b = w.text(&w.s, false).await;
    // Newest first, pinned first.
    assert_eq!(ids(&w.list(&w.s).await), vec![b.to_b64url(), a.to_b64url()]);
    let seq0 = w.list(&w.s).await["seq"].as_u64().unwrap();
    let other = w.device(Platform::Web);
    let os = w.session(&other, SessionKind::Web);
    let patch = |s: &TestSession, id: PasteId, body: Value| {
        w.app
            .req(Method::PATCH, &format!("/v1/pastes/{id}"))
            .session(s)
            .json(&body)
            .send()
    };
    let r = patch(&os, a, json!({ "pinned": true })).await;
    r.assert_status(200);
    assert_eq!(r.json()["header"]["pinned"], true);
    let l = w.list(&w.s).await;
    assert_eq!(ids(&l), vec![a.to_b64url(), b.to_b64url()]);
    assert_eq!(l["seq"].as_u64().unwrap(), seq0 + 1);
    // expires_at: null = never, refused under a finite cap (D90 (2), Strict = 366 d); a value
    // within the create bounds; absent = unchanged.
    let r = patch(&w.s, a, json!({ "expires_at": null })).await;
    r.assert_error(400, "bad_request");
    assert_eq!(r.json()["error"]["details"]["reason"], "paste_lifetime_cap");
    let e = w.app.now() + 3_600_000;
    let r = patch(&w.s, a, json!({ "expires_at": e })).await;
    assert_eq!(r.json()["header"]["expires_at"], e);
    patch(&w.s, a, json!({ "expires_at": w.app.now() + 59_000 }))
        .await
        .assert_error(400, "bad_request");
    patch(&w.s, a, json!({}))
        .await
        .assert_error(400, "bad_request");
    patch(&w.s, a, json!({ "burn": true }))
        .await
        .assert_error(400, "bad_request");
    w.app
        .req(Method::PATCH, &format!("/v1/pastes/{a}"))
        .session(&w.s)
        .json(&json!({ "pinned": false }))
        .no_csrf()
        .send()
        .await
        .assert_error(403, "csrf");
    // Delete: any device; row (and blob) gone, seq bumped.
    let (f, _) = w.file(&w.s, false, 2000).await;
    let path = w.app.state.paste_blobs.final_path(f.as_bytes());
    let seq1 = w.list(&w.s).await["seq"].as_u64().unwrap();
    w.app
        .req(Method::DELETE, &format!("/v1/pastes/{f}"))
        .session(&os)
        .send()
        .await
        .assert_status(204);
    assert!(!path.exists());
    assert_eq!(w.list(&w.s).await["seq"].as_u64().unwrap(), seq1 + 1);
    w.app
        .req(Method::DELETE, &format!("/v1/pastes/{f}"))
        .session(&os)
        .send()
        .await
        .assert_error(404, "not_found");
    // An unfinished upload can be deleted (aborted) too.
    let u = new_id();
    let mut body = w.body(u);
    body["blob_size"] = json!(blob_len(100).unwrap());
    w.create_raw(&w.s, &body).await.assert_status(201);
    w.app
        .req(Method::DELETE, &format!("/v1/pastes/{u}"))
        .session(&w.s)
        .send()
        .await
        .assert_status(204);
}

#[tokio::test]
async fn gc_expired_taken_and_stale() {
    let w = W::new().await;
    let id = w
        .create_raw(&w.s, &{
            let mut b = w.body(new_id());
            b["expires_at"] = json!(w.app.now() + MIN);
            b
        })
        .await
        .json()["header"]["paste_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let keep = w.text(&w.s, false).await;
    let (fid, _) = w.file(&w.s, false, 5000).await;
    let fpath = w.app.state.paste_blobs.final_path(fid.as_bytes());
    let a = fid;
    w.app.db(move |c| {
        c.execute(
            "UPDATE pastes SET expires_at = ?2 WHERE paste_id = ?1",
            rusqlite::params![&a.as_bytes()[..], 1_800_000_000_000i64 + MIN],
        )?;
        Ok(())
    });
    // A stale upload with a part on disk.
    let up = new_id();
    let blob = fake_blob(100);
    let mut b = w.body(up);
    b["blob_size"] = json!(blob.len());
    w.create_raw(&w.s, &b).await.assert_status(201);
    w.part(&w.s, up, 0, &blob).await.assert_status(200);
    let ppath = w.app.state.paste_blobs.part_path(up.as_bytes());
    assert!(ppath.exists());
    let seq0 = w.list(&w.s).await["seq"].as_u64().unwrap();
    // At expires_at the paste is gone from every route at once, before the GC runs.
    w.advance(MIN);
    let l = w.list(&w.s).await;
    assert_eq!(ids(&l), vec![keep.to_b64url()]);
    w.get(&w.s, &format!("/v1/pastes/{id}"))
        .await
        .assert_error(404, "not_found");
    gc::gc(w.app.state.clone()).await;
    assert_eq!(w.count("SELECT COUNT(*) FROM pastes"), 2);
    assert!(!fpath.exists());
    // Expiry bumps the seq once per account.
    assert_eq!(w.list(&w.s).await["seq"].as_u64().unwrap(), seq0 + 1);
    // The upload goes 1 h after its last activity, without a seq bump.
    w.advance(59 * MIN);
    gc::gc(w.app.state.clone()).await;
    assert!(ppath.exists());
    w.advance(2 * MIN);
    gc::gc(w.app.state.clone()).await;
    assert!(!ppath.exists());
    assert_eq!(w.count("SELECT COUNT(*) FROM pastes"), 1);
    assert_eq!(w.list(&w.s).await["seq"].as_u64().unwrap(), seq0 + 1);
}

#[tokio::test]
async fn startup_pass_prunes_expired() {
    let w = W::new().await;
    let mut b = w.body(new_id());
    b["expires_at"] = json!(w.app.now() + MIN);
    w.create_raw(&w.s, &b).await.assert_status(201);
    w.text(&w.s, false).await;
    // A text paste has no files: nothing to remove, but the row goes.
    let n = gc::startup(
        &w.app.state.db,
        &w.app.state.paste_blobs,
        w.app.now() + MIN,
        None,
    )
    .unwrap();
    assert_eq!(n, 0);
    assert_eq!(w.count("SELECT COUNT(*) FROM pastes"), 1);
}

#[tokio::test]
async fn rotation_paste_root_rule() {
    use pvault_server::auth::session::{SessionCtx, TokenTransport};
    use pvault_server::db::accounts::AccountState;
    use pvault_server::gate::NodeIdentity;
    use pvault_server::routes::pastes::root::apply_rotation_paste_root;
    let w = W::new().await;
    let ctx = SessionCtx {
        session_id: w.s.session_id,
        account_id: w.acct.account_id,
        device_id: w.dev.device_id,
        kind: SessionKind::Mp,
        platform: Platform::Linux,
        role: Platform::Linux.role(),
        sign_alg: pvault_core::device::SignAlg::Ed25519,
        sign_pk: w.dev.sign_pk.to_vec(),
        account_state: AccountState::Active,
        node: NodeIdentity {
            node_stable_id: PHONE.stable_id.into(),
            node_name: PHONE.name.into(),
            peer_ip: PHONE.addr(),
        },
        created_at: 0,
        token_expires_at: 0,
        absolute_expires_at: 0,
        transport: TokenTransport::Bearer,
        last_used_at: 0,
    };
    let field = |u: u32, e: u32, glen: usize| {
        json!({ "user_key_epoch": u, "paste_root_epoch": e,
                "grant": b64(&vec![7u8; glen]), "sig": b64(&[8; 64]) })
    };
    let run_as = |transition: bool, f: Option<Value>| {
        let ctx = ctx.clone();
        w.app
            .db(move |c| apply_rotation_paste_root(c, &ctx, 0, transition, 2, f.as_ref()))
    };
    let run = |f: Option<Value>| run_as(true, f);
    let stored = || {
        w.app.db(|c| {
            Ok(c.query_row(
                "SELECT paste_root_user_epoch, paste_root_epoch FROM accounts",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )?)
        })
    };
    // Absent → None; anything not matching (another root epoch, the old user epoch, bad shapes,
    // junk) → ignored, Some(false); the stored grant is unchanged.
    assert_eq!(run(None), None);
    for f in [
        field(2, 2, 1168),
        field(1, 1, 1168),
        field(3, 1, 1168),
        field(2, 1, 1167),
        json!({ "nonsense": true }),
        json!("x"),
    ] {
        assert_eq!(run(Some(f.clone())), Some(false), "{f}");
        assert_eq!(stored(), (1, 1));
    }
    // A rotation that isn't a user-key transition (kind 0x00, vault keys only) never stores it, even
    // a field that would otherwise match.
    assert_eq!(run_as(false, None), None);
    assert_eq!(run_as(false, Some(field(2, 1, 1168))), Some(false));
    assert_eq!(stored(), (1, 1));
    // Same root epoch, the rotation's new user epoch → stored.
    assert_eq!(run(Some(field(2, 1, 1168))), Some(true));
    assert_eq!(stored(), (2, 1));
    // Not again for the same user epoch (it must rise above the stored grant's).
    assert_eq!(run(Some(field(2, 1, 1168))), Some(false));
}

#[tokio::test]
async fn reset_to_any_higher_epoch_within_the_guard() {
    let w = W::new().await;
    w.text(&w.s, false).await;
    // Equal or lower without a user-epoch rise → 409.
    w.put_root(&w.s, 1, 1)
        .await
        .assert_error(409, "paste_root_exists");
    // Above stored + 65 536, or u32::MAX → 400 paste_root_epoch.
    for e in [1 + 65_537, u32::MAX] {
        let r = w.put_root(&w.s, 1, e).await;
        r.assert_error(400, "bad_request");
        assert_eq!(r.json()["error"]["details"]["reason"], "paste_root_epoch");
    }
    // A jump of +3 is a reset: every paste goes.
    w.put_root(&w.s, 1, 4).await.assert_status(204);
    assert!(ids(&w.list(&w.s).await).is_empty());
    let g = w.get(&w.s, "/v1/paste-root").await.json();
    assert_eq!(g["paste_root_epoch"], 4);
    for e in [1, 3, 4] {
        w.put_root(&w.s, 1, e)
            .await
            .assert_error(409, "paste_root_exists");
    }
    // The guard is relative to the stored epoch: exactly +65 536 is fine.
    w.put_root(&w.s, 1, 4 + 65_536).await.assert_status(204);
    // Creation (no grant yet) may name any epoch up to 65 536 (a device's HWM + 1 after a restore
    // to before any root); above that, or u32::MAX, is refused.
    let other = TestDevice::new(Platform::Linux);
    let acct2 = w.app.seed_account("other", other.device_id);
    w.app.seed_device(&acct2, &other);
    let s2 = w.app.login(&acct2, &other, SessionKind::Mp, &PHONE);
    w.put_root(&s2, 1, u32::MAX)
        .await
        .assert_error(400, "bad_request");
    w.put_root(&s2, 1, 65_537)
        .await
        .assert_error(400, "bad_request");
    w.put_root(&s2, 1, 3).await.assert_status(204);
    let g = w.get(&s2, "/v1/paste-root").await.json();
    assert_eq!(g["paste_root_epoch"], 3);
}

#[tokio::test]
async fn uploads_only_from_the_creating_session() {
    let w = W::new().await;
    let id = new_id();
    let blob = fake_blob(1000);
    let mut b = w.body(id);
    b["blob_size"] = json!(blob.len());
    w.create_raw(&w.s, &b).await.assert_status(201);
    // Another session of the same device: no parts, no complete, no resume.
    let s2 = w.session(&w.dev, SessionKind::Unlock);
    w.part(&s2, id, 0, &blob)
        .await
        .assert_error(404, "not_found");
    w.create_raw(&s2, &b)
        .await
        .assert_error(409, "upload_conflict");
    w.part(&w.s, id, 0, &blob).await.assert_status(200);
    w.complete(&s2, id, &Sha256::digest(&blob))
        .await
        .assert_error(404, "not_found");
    w.complete(&w.s, id, &Sha256::digest(&blob))
        .await
        .assert_status(200);
    // Once complete, a repeat from any session of the account is a plain 200.
    w.create_raw(&s2, &b).await.assert_status(200);
}

#[tokio::test]
async fn concurrent_creates_at_the_quota_edge() {
    let app = TestApp::with_config(|c| c.paste.max_live = 100).await;
    let w = W::with(app).await;
    let (a, d, sid, now) = (
        w.acct.account_id,
        w.dev.device_id,
        w.s.session_id,
        w.app.now(),
    );
    w.app.db(move |c| {
        for i in 0..99u8 {
            c.execute(
                "INSERT INTO pastes (paste_id, account_id, sender_device_id, sender_session_id,
                     paste_root_epoch, client_created_at, created_at, burn, pinned, record, state,
                     updated_at)
                 VALUES (?1, ?2, ?3, ?4, 1, ?5, ?5, 0, 0, x'00', 'complete', ?5)",
                rusqlite::params![
                    &[i; 16][..],
                    &a.as_bytes()[..],
                    &d.as_bytes()[..],
                    &sid.as_bytes()[..],
                    now
                ],
            )?;
        }
        Ok(())
    });
    let (b1, b2, b3, b4) = (
        w.body(new_id()),
        w.body(new_id()),
        w.body(new_id()),
        w.body(new_id()),
    );
    let (r1, r2, r3, r4) = tokio::join!(
        w.create_raw(&w.s, &b1),
        w.create_raw(&w.s, &b2),
        w.create_raw(&w.s, &b3),
        w.create_raw(&w.s, &b4),
    );
    let mut codes: Vec<u16> = [&r1, &r2, &r3, &r4]
        .iter()
        .map(|r| r.status.as_u16())
        .collect();
    codes.sort();
    assert_eq!(codes, vec![201, 413, 413, 413]);
    assert_eq!(w.count("SELECT COUNT(*) FROM pastes"), 100);
}

#[tokio::test]
async fn startup_gc_file_error_does_not_block() {
    let w = W::new().await;
    let (stuck, _) = w.file(&w.s, false, 5000).await;
    let (gone, _) = w.file(&w.s, false, 5000).await;
    let (a, b) = (stuck, gone);
    w.app.db(move |c| {
        c.execute(
            "UPDATE pastes SET expires_at = ?3 WHERE paste_id IN (?1, ?2)",
            rusqlite::params![
                &a.as_bytes()[..],
                &b.as_bytes()[..],
                1_800_000_000_000i64 + MIN
            ],
        )?;
        Ok(())
    });
    // A blob that can't be removed (a non-empty directory in its place).
    let stuck_path = w.app.state.paste_blobs.final_path(stuck.as_bytes());
    std::fs::remove_file(&stuck_path).unwrap();
    std::fs::create_dir(&stuck_path).unwrap();
    std::fs::write(stuck_path.join("x"), b"x").unwrap();
    let gone_path = w.app.state.paste_blobs.final_path(gone.as_bytes());
    let n = gc::startup(
        &w.app.state.db,
        &w.app.state.paste_blobs,
        w.app.now() + MIN,
        None,
    )
    .unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        w.count("SELECT COUNT(*) FROM pastes"),
        0,
        "rows go first, whatever the files do"
    );
    assert!(!gone_path.exists());
    assert!(stuck_path.exists());
    // The periodic GC carries on the same way.
    gc::gc(w.app.state.clone()).await;
}
