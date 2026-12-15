//! Storage: migrations, pragmas, audit chain, challenge rules, sessions and seeded data.

mod common;

use common::*;
use pvault_core::device::Purpose;
use pvault_core::encoding::{AccountId, DeviceId};
use pvault_server::auth::challenge::{ChallengeError, consume, ttl_ms};
use pvault_server::db::audit::{AuditEntry, Outcome, record, verify_chain};
use pvault_server::db::{Db, DbOpenError, LATEST_SCHEMA_VERSION, meta};
use serde_json::json;

#[test]
fn migrations_and_pragmas() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("x.db");
    let db = Db::open(&p).unwrap();
    db.blocking(|c| {
        let v: Vec<u8> = c
            .query_row("SELECT value FROM server_meta WHERE key = 'schema_version'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, LATEST_SCHEMA_VERSION.to_string().into_bytes());
        let mode: String = c.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
        assert_eq!(mode, "wal");
        let fk: i64 = c.query_row("PRAGMA foreign_keys", [], |r| r.get(0)).unwrap();
        assert_eq!(fk, 1);
        // Every table is STRICT.
        let non_strict: i64 = c
            .query_row(
                "SELECT count(*) FROM pragma_table_list WHERE schema = 'main' AND name NOT LIKE 'sqlite_%' AND strict = 0",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(non_strict, 0);
        // STRICT + CHECK refuse wrong types and lengths.
        assert!(c.execute("INSERT INTO challenges VALUES (x'00', x'00', x'00', 1, 0, NULL)", []).is_err());
        assert!(c
            .execute("INSERT INTO challenges VALUES (?1, ?2, ?2, 'one', 0, NULL)", rusqlite::params![&[0u8; 32][..], &[0u8; 16][..]])
            .is_err());
    });
    drop(db);
    // Reopening is a no-op; a newer schema is refused.
    let db = Db::open(&p).unwrap();
    db.blocking(|c| {
        c.execute(
            "UPDATE server_meta SET value = CAST('99' AS BLOB) WHERE key = 'schema_version'",
            [],
        )
        .unwrap();
    });
    drop(db);
    assert!(matches!(
        Db::open(&p),
        Err(DbOpenError::TooNew { found: 99, .. })
    ));
}

#[tokio::test]
async fn audit_chain_detects_edits() {
    let app = TestApp::new().await;
    let a = AccountId::from_bytes([1; 16]);
    for i in 0..5 {
        let e = AuditEntry::new("login", Outcome::Ok)
            .account(a)
            .detail(json!({ "i": i }));
        app.db(move |c| record(c, T0 + i, &e));
    }
    assert_eq!(app.db(verify_chain), None);
    app.db(|c| {
        c.execute("UPDATE audit_log SET outcome = 'fail' WHERE id = 3", [])?;
        Ok(())
    });
    assert_eq!(app.db(verify_chain), Some(4));
    let rows = app.db(move |c| pvault_server::db::audit::list(c, &a, Some(5), 2));
    assert_eq!(rows.iter().map(|r| r.id).collect::<Vec<_>>(), vec![4, 3]);
}

/// Audit run 1, hardening: the daily check reads the chain in pages; a break is found across a
/// page boundary and a whole chain ends with `done`.
#[tokio::test]
async fn audit_chain_checks_in_pages() {
    use pvault_server::db::audit::verify_chain_page;
    let app = TestApp::new().await;
    for i in 0..25 {
        let e = AuditEntry::new("login", Outcome::Ok).detail(json!({ "i": i }));
        app.db(move |c| record(c, T0 + i, &e));
    }
    let walk = |app: &TestApp| {
        let mut from = None;
        let mut pages = 0;
        loop {
            let p = app.db(move |c| verify_chain_page(c, from, 10));
            pages += 1;
            if p.broken_at.is_some() || p.done {
                return (p.broken_at, pages);
            }
            from = p.last;
        }
    };
    assert_eq!(walk(&app), (None, 3));
    // Row 11 rewritten: row 12's prev_hash no longer matches it (both on page 2).
    app.db(|c| {
        c.execute("UPDATE audit_log SET outcome = 'fail' WHERE id = 11", [])?;
        Ok(())
    });
    assert_eq!(walk(&app), (Some(12), 2));
    assert_eq!(app.db(verify_chain), Some(12));
    // A break right at a page boundary (row 10 is the last of page 1, row 11 the first of page 2).
    app.db(|c| {
        c.execute("UPDATE audit_log SET outcome = 'ok' WHERE id = 11", [])?;
        c.execute("UPDATE audit_log SET outcome = 'fail' WHERE id = 10", [])?;
        Ok(())
    });
    assert_eq!(walk(&app), (Some(11), 2));
}

#[tokio::test]
async fn challenge_rules() {
    let app = TestApp::new().await;
    let (a, d) = (
        AccountId::from_bytes([1; 16]),
        DeviceId::from_bytes([2; 16]),
    );
    let now = app.now();
    let try_consume = |ch: [u8; 32], p: Purpose, a: AccountId, d: DeviceId, at: i64| {
        app.db(move |c| consume(c, at, &ch, p, &a, &d))
    };
    let ch = app.challenge(a, d, Purpose::Login);
    assert_eq!(try_consume(ch, Purpose::Login, a, d, now), Ok(()));
    assert_eq!(
        try_consume(ch, Purpose::Login, a, d, now),
        Err(ChallengeError::Used)
    );
    let ch = app.challenge(a, d, Purpose::Login);
    assert_eq!(
        try_consume(ch, Purpose::Unlock, a, d, now),
        Err(ChallengeError::WrongPurpose)
    );
    // burnt even after a wrong-purpose attempt
    assert_eq!(
        try_consume(ch, Purpose::Login, a, d, now),
        Err(ChallengeError::Used)
    );
    let ch = app.challenge(a, d, Purpose::Login);
    assert_eq!(
        try_consume(ch, Purpose::Login, a, DeviceId::from_bytes([3; 16]), now),
        Err(ChallengeError::WrongBinding)
    );
    let ch = app.challenge(a, d, Purpose::Refresh);
    assert_eq!(
        try_consume(ch, Purpose::Refresh, a, d, now + ttl_ms(Purpose::Refresh)),
        Err(ChallengeError::Expired)
    );
    assert_eq!(
        try_consume([9; 32], Purpose::Login, a, d, now),
        Err(ChallengeError::Unknown)
    );
    assert_eq!(ttl_ms(Purpose::Signup), 15 * 60_000);
    assert_eq!(ttl_ms(Purpose::Recover), 30 * 60_000);
}

#[tokio::test]
async fn seeded_account_is_consistent() {
    let app = TestApp::new().await;
    let (acct, dev, _s) = app.seed_account_with_device("alex");
    let a = acct.account_id;
    let (row, head, dev_row) = app.db(move |c| {
        Ok((
            pvault_server::db::accounts::get(c, &a)?.unwrap(),
            pvault_server::db::manifests::account_head(c, &a)?.unwrap(),
            pvault_server::db::devices::list(c, &a)?,
        ))
    });
    assert_eq!(row.username, "alex");
    assert_eq!(head.seq, 1);
    assert_eq!(&head.manifest[..], acct.head.bytes());
    assert_eq!(dev_row.len(), 1);
    assert_eq!(dev_row[0].device_id, dev.device_id);
    // The stored AuthHash verifies the AuthKey with the core.
    pvault_core::kdf::server::verify_auth_hash(&acct.auth_key, &row.auth_hash).unwrap();
    // The bundle opens with the KEK and the stored KdfParams.
    pvault_core::keys::UserKeyBundle::open_kek(
        &row.bundle_kek,
        &acct.kek,
        &pvault_core::keys::BundleKekAd {
            account_id: a,
            user_key_epoch: 1,
            kdf_params: acct.kdf_params,
        },
    )
    .unwrap();
    // Sign-up closed once an account exists.
    assert!(app.db(meta::signup_closed));
}
