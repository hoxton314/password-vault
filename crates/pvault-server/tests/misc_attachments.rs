//! Attachments (api.md §6, §8 rows 36–40) through the real router.

mod common;

use common::*;
use http::Method;
use pvault_core::attachment::{
    AttachmentContext, blob_len, encrypt_attachment, generate_attachment_key,
};
use pvault_core::encoding::{AccountId, AttachmentId, ItemId, VaultId, encode_b64url};
use pvault_core::rng::OsRng;
use pvault_server::db::sessions::SessionKind;
use pvault_server::http::ratelimit::ThrottleKind;
use pvault_server::http::role::Platform;
use pvault_server::routes::misc::attachments;
use serde_json::json;
use sha2::{Digest, Sha256};

const PART: usize = 8 << 20;

fn seed_vault(app: &TestApp, account: AccountId, role: &str) -> VaultId {
    let v = VaultId::random(&mut OsRng).unwrap();
    let role = role.to_owned();
    let now = app.now();
    app.db(move |c| {
        c.execute(
            "INSERT INTO vaults (vault_id, created_by, created_at, vault_key_epoch, head_seq)
             VALUES (?1, ?2, ?3, 1, 1)",
            rusqlite::params![&v.as_bytes()[..], &account.as_bytes()[..], now],
        )?;
        c.execute(
            "INSERT INTO vault_grants (vault_id, account_id, role, vault_key_epoch, grant, created_at)
             VALUES (?1, ?2, ?3, 1, zeroblob(1168), ?4)",
            rusqlite::params![&v.as_bytes()[..], &account.as_bytes()[..], role, now],
        )?;
        Ok(())
    });
    v
}

/// A real blob made with the core (small file).
fn real_blob(vault: VaultId, item: ItemId, att: AttachmentId, plaintext: &[u8]) -> Vec<u8> {
    let key = generate_attachment_key(&mut OsRng).unwrap();
    let ctx = AttachmentContext {
        vault_id: vault,
        item_id: item,
        attachment_id: att,
    };
    encrypt_attachment(&key, &ctx, plaintext, &mut OsRng)
        .unwrap()
        .0
}

/// A blob-shaped byte string of a canonical length (the server never decrypts; it checks the header,
/// the length and the hash).
fn fake_blob(plaintext_len: u64) -> Vec<u8> {
    let n = blob_len(plaintext_len).unwrap() as usize;
    let mut b: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
    b[..4].copy_from_slice(b"PVA1");
    b[4] = 1;
    b
}

struct Setup {
    app: TestApp,
    acct: TestAccount,
    dev: TestDevice,
    s: TestSession,
    vault: VaultId,
}

async fn setup() -> Setup {
    let app = TestApp::new().await;
    let (acct, dev, s) = app.seed_account_with_device("owner");
    let vault = seed_vault(&app, acct.account_id, "owner");
    Setup {
        app,
        acct,
        dev,
        s,
        vault,
    }
}

impl Setup {
    /// A fresh session (tokens live 5 min).
    fn relogin(&mut self) {
        self.s = self
            .app
            .login(&self.acct, &self.dev, SessionKind::Mp, &PHONE);
    }

    async fn create(&self, att: AttachmentId, item: ItemId, size: u64) -> TestResponse {
        self.app
            .req(Method::POST, &format!("/v1/vaults/{}/attachments", self.vault))
            .session(&self.s)
            .idem(&idem_key())
            .json(&json!({ "attachment_id": att.to_b64url(), "item_id": item.to_b64url(), "size": size }))
            .send()
            .await
    }

    async fn part(&self, att: AttachmentId, n: usize, bytes: &[u8]) -> TestResponse {
        self.app
            .req(Method::PUT, &format!("/v1/attachments/{att}/parts/{n}"))
            .session(&self.s)
            .header("content-type", "application/octet-stream")
            .body(bytes.to_vec())
            .send()
            .await
    }

    async fn complete(&self, att: AttachmentId, hash: &[u8]) -> TestResponse {
        self.app
            .req(Method::POST, &format!("/v1/attachments/{att}/complete"))
            .session(&self.s)
            .json(&json!({ "blob_hash": encode_b64url(hash) }))
            .send()
            .await
    }

    /// Create + every part + complete.
    async fn upload(&self, att: AttachmentId, item: ItemId, blob: &[u8]) {
        self.create(att, item, blob.len() as u64)
            .await
            .assert_status(201);
        for (n, chunk) in blob.chunks(PART).enumerate() {
            self.part(att, n, chunk).await.assert_status(200);
        }
        let h = Sha256::digest(blob);
        self.complete(att, &h).await.assert_status(200);
    }

    fn row_state(&self, att: AttachmentId) -> Option<(String, i64)> {
        self.app.db(move |c| {
            use rusqlite::OptionalExtension;
            Ok(c.query_row(
                "SELECT state, received FROM attachments WHERE attachment_id = ?1",
                [&att.as_bytes()[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
        })
    }
}

fn ids() -> (AttachmentId, ItemId) {
    (
        AttachmentId::random(&mut OsRng).unwrap(),
        ItemId::random(&mut OsRng).unwrap(),
    )
}

#[tokio::test]
async fn upload_resume_complete_download_multipart() {
    let t = setup().await;
    let (att, item) = ids();
    let blob = fake_blob((PART as u64) + 70_000); // two parts
    let size = blob.len() as u64;

    let r = t.create(att, item, size).await;
    r.assert_status(201);
    assert_eq!(r.json()["received"], 0);
    assert_eq!(r.json()["state"], "uploading");

    t.part(att, 0, &blob[..PART]).await.assert_status(200);
    // Resume: the same declaration answers the progress.
    let r = t.create(att, item, size).await;
    r.assert_status(200);
    assert_eq!(r.json()["received"], PART as u64);
    // Repeating part 0 is out of order now.
    let r = t.part(att, 0, &blob[..PART]).await;
    r.assert_error(409, "upload_conflict");
    assert_eq!(r.json()["error"]["details"]["received"], PART as u64);
    // Complete before everything arrived.
    t.complete(att, &Sha256::digest(&blob))
        .await
        .assert_error(409, "upload_conflict");

    let r = t.part(att, 1, &blob[PART..]).await;
    r.assert_status(200);
    assert_eq!(r.json()["received"], size);

    let h = Sha256::digest(&blob);
    let r = t.complete(att, &h).await;
    r.assert_status(200);
    assert_eq!(r.json()["state"], "complete");
    // Idempotent for the same hash; a different hash conflicts.
    t.complete(att, &h).await.assert_status(200);
    t.complete(att, &[0u8; 32])
        .await
        .assert_error(409, "upload_conflict");
    assert_eq!(t.row_state(att).unwrap().0, "complete");
    // Final path, no part file.
    let blobs = &t.app.state.blobs;
    assert!(blobs.final_path(att.as_bytes()).exists());
    assert!(!blobs.part_path(att.as_bytes()).exists());

    let r = t
        .app
        .req(Method::GET, &format!("/v1/attachments/{att}"))
        .session(&t.s)
        .send()
        .await;
    r.assert_status(200);
    assert_eq!(&r.body[..], &blob[..]);
    assert_eq!(r.headers["content-type"], "application/octet-stream");
    assert_eq!(r.headers["accept-ranges"], "bytes");
    assert_eq!(r.headers["etag"], format!("\"{}\"", encode_b64url(&h)));
}

#[tokio::test]
async fn ranges_and_roles_on_download() {
    let t = setup().await;
    let (att, item) = ids();
    let blob = real_blob(t.vault, item, att, b"synthetic attachment contents");
    t.upload(att, item, &blob).await;
    let size = blob.len();
    let path = format!("/v1/attachments/{att}");

    let r = t
        .app
        .req(Method::GET, &path)
        .session(&t.s)
        .header("range", "bytes=4-9")
        .send()
        .await;
    r.assert_status(206);
    assert_eq!(&r.body[..], &blob[4..10]);
    assert_eq!(r.headers["content-range"], format!("bytes 4-9/{size}"));

    let r = t
        .app
        .req(Method::GET, &path)
        .session(&t.s)
        .header("range", "bytes=-5")
        .send()
        .await;
    r.assert_status(206);
    assert_eq!(&r.body[..], &blob[size - 5..]);

    let r = t
        .app
        .req(Method::GET, &path)
        .session(&t.s)
        .header("range", "bytes=10-")
        .send()
        .await;
    r.assert_status(206);
    assert_eq!(&r.body[..], &blob[10..]);

    let r = t
        .app
        .req(Method::GET, &path)
        .session(&t.s)
        .header("range", &format!("bytes={size}-"))
        .send()
        .await;
    r.assert_error(416, "range_not_satisfiable");
    assert_eq!(r.headers["content-range"], format!("bytes */{size}"));

    // If-Range with a stale validator → the whole body.
    let r = t
        .app
        .req(Method::GET, &path)
        .session(&t.s)
        .header("range", "bytes=0-1")
        .header("if-range", "\"other\"")
        .send()
        .await;
    r.assert_status(200);
    assert_eq!(r.body.len(), size);

    // Every role may download (api.md §4.16).
    for platform in [Platform::Extension, Platform::Web] {
        let dev = TestDevice::new(platform);
        t.app.seed_device(&t.acct, &dev);
        let kind = if platform == Platform::Web {
            SessionKind::Web
        } else {
            SessionKind::Mp
        };
        let s = t.app.login(&t.acct, &dev, kind, &PHONE);
        let r = t.app.req(Method::GET, &path).session(&s).send().await;
        r.assert_status(200);
        assert_eq!(&r.body[..], &blob[..]);
    }

    // Unknown id, and another account's attachment, are both 404.
    let (other_att, _) = ids();
    t.app
        .req(Method::GET, &format!("/v1/attachments/{other_att}"))
        .session(&t.s)
        .send()
        .await
        .assert_error(404, "not_found");
    let (_, _, s2) = t.app.seed_account_with_device("someone-else");
    t.app
        .req(Method::GET, &path)
        .session(&s2)
        .send()
        .await
        .assert_error(404, "not_found");

    // No session.
    t.app
        .req(Method::GET, &path)
        .send()
        .await
        .assert_error(401, "unauthenticated");
}

#[tokio::test]
async fn uploads_are_native_only_and_need_write() {
    let t = setup().await;
    let (att, item) = ids();
    // Extension and web sessions can't upload.
    for platform in [Platform::Extension, Platform::Web] {
        let dev = TestDevice::new(platform);
        t.app.seed_device(&t.acct, &dev);
        let kind = if platform == Platform::Web {
            SessionKind::Web
        } else {
            SessionKind::Mp
        };
        let s = t.app.login(&t.acct, &dev, kind, &PHONE);
        let r = t
            .app
            .req(Method::POST, &format!("/v1/vaults/{}/attachments", t.vault))
            .session(&s)
            .idem(&idem_key())
            .json(&json!({ "attachment_id": att.to_b64url(), "item_id": item.to_b64url(), "size": 40 }))
            .send()
            .await;
        r.assert_error(403, "native_app_required");
        let r = t
            .app
            .req(Method::PUT, &format!("/v1/attachments/{att}/parts/0"))
            .session(&s)
            .header("content-type", "application/octet-stream")
            .body(vec![0u8; 40])
            .send()
            .await;
        r.assert_error(403, "native_app_required");
        let r = t
            .app
            .req(Method::DELETE, &format!("/v1/attachments/{att}"))
            .session(&s)
            .send()
            .await;
        r.assert_error(403, "native_app_required");
    }

    // A read-only grant can't upload.
    let ro = seed_vault(&t.app, t.acct.account_id, "read");
    let r = t
        .app
        .req(Method::POST, &format!("/v1/vaults/{ro}/attachments"))
        .session(&t.s)
        .idem(&idem_key())
        .json(&json!({ "attachment_id": att.to_b64url(), "item_id": item.to_b64url(), "size": 40 }))
        .send()
        .await;
    r.assert_error(403, "forbidden");

    // Unknown vault, or one of another account → 404.
    let (other, _, _) = t.app.seed_account_with_device("other");
    let foreign = seed_vault(&t.app, other.account_id, "owner");
    for v in [VaultId::random(&mut OsRng).unwrap(), foreign] {
        let r = t
            .app
            .req(Method::POST, &format!("/v1/vaults/{v}/attachments"))
            .session(&t.s)
            .idem(&idem_key())
            .json(&json!({ "attachment_id": att.to_b64url(), "item_id": item.to_b64url(), "size": 40 }))
            .send()
            .await;
        r.assert_error(404, "not_found");
    }

    // Idempotency-Key is required on create.
    let r = t
        .app
        .req(Method::POST, &format!("/v1/vaults/{}/attachments", t.vault))
        .session(&t.s)
        .json(&json!({ "attachment_id": att.to_b64url(), "item_id": item.to_b64url(), "size": 40 }))
        .send()
        .await;
    r.assert_error(400, "bad_request");
    // …and a retry with the same key replays the stored answer.
    let key = idem_key();
    let body = json!({ "attachment_id": att.to_b64url(), "item_id": item.to_b64url(), "size": 40 });
    let path = format!("/v1/vaults/{}/attachments", t.vault);
    let first = t
        .app
        .req(Method::POST, &path)
        .session(&t.s)
        .idem(&key)
        .json(&body)
        .send()
        .await;
    first.assert_status(201);
    let again = t
        .app
        .req(Method::POST, &path)
        .session(&t.s)
        .idem(&key)
        .json(&body)
        .send()
        .await;
    again.assert_status(201);
    assert_eq!(again.headers["pvault-idempotent-replay"], "1");
    // Same id, different declaration.
    let r = t.create(att, item, 56).await;
    r.assert_error(409, "attachment_exists");
}

#[tokio::test]
async fn sizes_and_quota_are_checked_before_writing() {
    let t = setup().await;
    let (att, item) = ids();
    let r = t.create(att, item, attachments::MAX_BLOB + 1).await;
    r.assert_error(413, "too_large");
    assert_eq!(r.json()["error"]["details"]["limit"], "attachment");
    t.create(att, item, 39)
        .await
        .assert_error(400, "bad_request");
    t.create(att, item, 24 + 65_552 + 16)
        .await
        .assert_error(400, "bad_request");
    assert!(t.row_state(att).is_none());

    // 10 GiB per account: an existing 9.9 GiB attachment leaves no room for 200 MiB more.
    let (big, _) = ids();
    let vault = t.vault;
    let now = t.app.now();
    t.app.db(move |c| {
        c.execute(
            "INSERT INTO attachments (attachment_id, vault_id, item_id, size, state, received, created_at)
             VALUES (?1, ?2, ?3, ?4, 'linked', ?4, ?5)",
            rusqlite::params![&big.as_bytes()[..], &vault.as_bytes()[..], &[1u8; 16][..],
                (10i64 << 30) - (100 << 20), now],
        )?;
        Ok(())
    });
    let r = t.create(att, item, blob_len(200 << 20).unwrap()).await;
    r.assert_error(413, "too_large");
    assert_eq!(
        r.json()["error"]["details"]["limit"],
        "attachments_per_account"
    );
    t.create(att, item, blob_len(50 << 20).unwrap())
        .await
        .assert_status(201);
}

#[tokio::test]
async fn part_checks() {
    let mut t = setup().await;
    let (att, item) = ids();
    let blob = fake_blob(1000);
    t.create(att, item, blob.len() as u64)
        .await
        .assert_status(201);

    // Wrong content type.
    let r = t
        .app
        .req(Method::PUT, &format!("/v1/attachments/{att}/parts/0"))
        .session(&t.s)
        .body(blob.clone())
        .send()
        .await;
    r.assert_error(400, "bad_request");
    // Too short, too long.
    t.part(att, 0, &blob[..blob.len() - 1])
        .await
        .assert_error(400, "bad_request");
    let mut long = blob.clone();
    long.push(0);
    t.part(att, 0, &long).await.assert_error(413, "too_large");
    // Not an attachment blob.
    let mut bad = blob.clone();
    bad[0] = b'X';
    t.part(att, 0, &bad).await.assert_error(400, "bad_request");
    let mut bad_fmt = blob.clone();
    bad_fmt[4] = 2;
    t.part(att, 0, &bad_fmt)
        .await
        .assert_error(400, "bad_request");
    // Out of order.
    t.part(att, 1, &blob)
        .await
        .assert_error(409, "upload_conflict");
    assert_eq!(t.row_state(att).unwrap().1, 0);

    // Bytes over the session's hourly allowance → 429, nothing written.
    t.app
        .state
        .throttle
        .consume(
            ThrottleKind::AttachmentBytes,
            &t.s.session_id.to_b64url(),
            (2 << 30) - 10,
            t.app.now(),
        )
        .unwrap();
    t.part(att, 0, &blob)
        .await
        .assert_error(429, "rate_limited");
    assert_eq!(t.row_state(att).unwrap().1, 0);
    t.app.advance(3_600_000);
    t.relogin();

    // A crash left garbage after `received`: the next part truncates it.
    t.app
        .state
        .blobs
        .append_part(att.as_bytes(), b"garbage")
        .unwrap();
    t.part(att, 0, &blob).await.assert_status(200);
    assert_eq!(
        std::fs::read(t.app.state.blobs.part_path(att.as_bytes())).unwrap(),
        blob
    );
    // Done: no more parts.
    t.part(att, 1, &blob)
        .await
        .assert_error(409, "upload_conflict");
    t.complete(att, &Sha256::digest(&blob))
        .await
        .assert_status(200);
    t.part(att, 0, &blob)
        .await
        .assert_error(409, "upload_conflict");
}

#[tokio::test]
async fn hash_mismatch_discards_the_upload() {
    let t = setup().await;
    let (att, item) = ids();
    let blob = fake_blob(500);
    t.create(att, item, blob.len() as u64)
        .await
        .assert_status(201);
    t.part(att, 0, &blob).await.assert_status(200);
    let r = t.complete(att, &[7u8; 32]).await;
    r.assert_error(422, "blob_invalid");
    assert_eq!(r.json()["error"]["details"]["reason"], "hash");
    assert_eq!(t.row_state(att).unwrap(), ("uploading".into(), 0));
    assert!(!t.app.state.blobs.part_path(att.as_bytes()).exists());
    // Start again from part 0.
    t.part(att, 0, &blob).await.assert_status(200);
    t.complete(att, &Sha256::digest(&blob))
        .await
        .assert_status(200);
    // Not downloadable while uploading, downloadable now.
    t.app
        .req(Method::GET, &format!("/v1/attachments/{att}"))
        .session(&t.s)
        .send()
        .await
        .assert_status(200);
}

#[tokio::test]
async fn abort_only_unlinked() {
    let t = setup().await;
    let (att, item) = ids();
    let blob = fake_blob(100);
    t.create(att, item, blob.len() as u64)
        .await
        .assert_status(201);
    t.part(att, 0, &blob).await.assert_status(200);
    // Not downloadable while uploading.
    t.app
        .req(Method::GET, &format!("/v1/attachments/{att}"))
        .session(&t.s)
        .send()
        .await
        .assert_error(404, "not_found");
    let r = t
        .app
        .req(Method::DELETE, &format!("/v1/attachments/{att}"))
        .session(&t.s)
        .send()
        .await;
    r.assert_status(204);
    assert!(t.row_state(att).is_none());
    assert!(!t.app.state.blobs.part_path(att.as_bytes()).exists());
    t.app
        .req(Method::DELETE, &format!("/v1/attachments/{att}"))
        .session(&t.s)
        .send()
        .await
        .assert_error(404, "not_found");

    // Complete → deletable; linked / orphan → 409.
    let (att2, item2) = ids();
    t.upload(att2, item2, &blob).await;
    for state in ["linked", "orphan"] {
        let s = state.to_owned();
        t.app.db(move |c| {
            c.execute(
                "UPDATE attachments SET state = ?2 WHERE attachment_id = ?1",
                rusqlite::params![&att2.as_bytes()[..], s],
            )?;
            Ok(())
        });
        let r = t
            .app
            .req(Method::DELETE, &format!("/v1/attachments/{att2}"))
            .session(&t.s)
            .send()
            .await;
        r.assert_error(409, "attachment_linked");
    }
    t.app.db(move |c| {
        c.execute(
            "UPDATE attachments SET state = 'complete' WHERE attachment_id = ?1",
            [&att2.as_bytes()[..]],
        )?;
        Ok(())
    });
    t.app
        .req(Method::DELETE, &format!("/v1/attachments/{att2}"))
        .session(&t.s)
        .send()
        .await
        .assert_status(204);
    assert!(!t.app.state.blobs.final_path(att2.as_bytes()).exists());
    // CSRF still applies.
    t.app
        .req(Method::DELETE, &format!("/v1/attachments/{att2}"))
        .session(&t.s)
        .no_csrf()
        .send()
        .await
        .assert_error(403, "csrf");
}

#[tokio::test]
async fn gc_job() {
    let mut t = setup().await;
    let blob = fake_blob(100);
    let (stale_up, i1) = ids();
    let (fresh_up, i2) = ids();
    let (done, i3) = ids();
    let (linked, i4) = ids();
    let (orphan, i5) = ids();
    t.create(stale_up, i1, blob.len() as u64)
        .await
        .assert_status(201);
    t.part(stale_up, 0, &blob).await.assert_status(200);
    t.upload(done, i3, &blob).await;
    t.upload(linked, i4, &blob).await;
    t.upload(orphan, i5, &blob).await;
    let now = t.app.now();
    t.app.db(move |c| {
        c.execute(
            "UPDATE attachments SET state = 'linked', linked_at = ?2 WHERE attachment_id = ?1",
            rusqlite::params![&linked.as_bytes()[..], now],
        )?;
        c.execute(
            "UPDATE attachments SET state = 'orphan', orphaned_at = ?2 WHERE attachment_id = ?1",
            rusqlite::params![&orphan.as_bytes()[..], now],
        )?;
        Ok(())
    });
    t.app.advance(23 * 3_600_000);
    t.relogin();
    t.create(fresh_up, i2, blob.len() as u64)
        .await
        .assert_status(201);
    t.part(fresh_up, 0, &blob).await.assert_status(200);

    // A stray part file without a row, older than 24 h.
    let stray = [0x5a; 16];
    t.app.state.blobs.append_part(&stray, b"x").unwrap();
    let f = std::fs::File::options()
        .write(true)
        .open(t.app.state.blobs.part_path(&stray))
        .unwrap();
    f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 86_400))
        .unwrap();

    // The backup job's staging dir (if the blob dir is ever the data dir) is never touched, even when
    // it holds blob-shaped names.
    let staging = t.app.state.blobs.root().join(".backup-staging");
    std::fs::create_dir_all(staging.join("ab")).unwrap();
    let staged = [
        staging.join("ab").join("ab".repeat(16)),
        staging.join(format!("{}.part", "cd".repeat(16))),
    ];
    for p in &staged {
        std::fs::write(p, b"x").unwrap();
        let f = std::fs::File::options().write(true).open(p).unwrap();
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 86_400))
            .unwrap();
    }

    attachments::gc(t.app.state.clone()).await;
    assert!(t.row_state(stale_up).is_some(), "23 h is not yet 24 h");
    for p in &staged {
        assert!(p.exists(), "{p:?} must survive GC");
    }
    assert!(!t.app.state.blobs.part_path(&stray).exists());

    t.app.advance(2 * 3_600_000);
    attachments::gc(t.app.state.clone()).await;
    assert!(t.row_state(stale_up).is_none());
    assert!(!t.app.state.blobs.part_path(stale_up.as_bytes()).exists());
    assert!(t.row_state(done).is_none());
    assert!(!t.app.state.blobs.final_path(done.as_bytes()).exists());
    assert!(t.row_state(orphan).is_none());
    assert!(t.row_state(linked).is_some());
    assert!(t.app.state.blobs.final_path(linked.as_bytes()).exists());
    assert!(
        t.row_state(fresh_up).is_some(),
        "recent activity keeps an upload"
    );
}
