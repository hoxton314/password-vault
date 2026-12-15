//! Numbered, one-way schema migrations, recorded in `server_meta.schema_version` (data-model §5.1).
//!
//! To change the schema, append a new file `schema/NNNN_*.sql` and a row to [`MIGRATIONS`]; never edit
//! an applied one. Each migration runs in its own transaction together with the version bump.

use rusqlite::{Connection, OptionalExtension};

use super::DbOpenError;

/// `(version, SQL)`, ascending, starting at 1.
const MIGRATIONS: &[(u32, &str)] = &[
    (1, include_str!("schema/0001_init.sql")),
    (2, include_str!("schema/0002_signup_webauthn.sql")),
    (3, include_str!("schema/0003_auth.sql")),
    (4, include_str!("schema/0004_sync.sql")),
    (5, include_str!("schema/0005_recovery.sql")),
    (6, include_str!("schema/0006_misc.sql")),
    (7, include_str!("schema/0007_pastes.sql")),
    (8, include_str!("schema/0008_device_key.sql")),
    (9, include_str!("schema/0009_policy.sql")),
    (10, include_str!("schema/0010_mds.sql")),
    (11, include_str!("schema/0011_keyless.sql")),
    (12, include_str!("schema/0012_evidence.sql")),
    (13, include_str!("schema/0013_key_add_evidence.sql")),
    (14, include_str!("schema/0014_attest_challenges.sql")),
    (15, include_str!("schema/0015_key_remove_evidence.sql")),
    (16, include_str!("schema/0016_signup_keyless.sql")),
    (17, include_str!("schema/0017_key_add_begun_mode.sql")),
];

/// The newest schema version this binary knows.
pub const LATEST_SCHEMA_VERSION: u32 = MIGRATIONS[MIGRATIONS.len() - 1].0;

fn current_version(conn: &Connection) -> rusqlite::Result<u32> {
    let has_meta: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'server_meta'",
            [],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if !has_meta {
        return Ok(0);
    }
    let v: Option<Vec<u8>> = conn
        .query_row(
            "SELECT value FROM server_meta WHERE key = 'schema_version'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(v.and_then(|b| std::str::from_utf8(&b).ok()?.parse().ok())
        .unwrap_or(0))
}

pub(super) fn migrate(conn: &mut Connection) -> Result<(), DbOpenError> {
    migrate_to(conn, LATEST_SCHEMA_VERSION)
}

/// [`migrate`] up to `target` only (tests of one migration on data written by the earlier ones).
fn migrate_to(conn: &mut Connection, target: u32) -> Result<(), DbOpenError> {
    let current = current_version(conn)?;
    if current > LATEST_SCHEMA_VERSION {
        return Err(DbOpenError::TooNew {
            found: current,
            supported: LATEST_SCHEMA_VERSION,
        });
    }
    for &(version, sql) in MIGRATIONS {
        if version <= current || version > target {
            continue;
        }
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute_batch(sql)?;
        tx.execute(
            "INSERT INTO server_meta (key, value) VALUES ('schema_version', ?1)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            [version.to_string().into_bytes()],
        )?;
        tx.commit()?;
        tracing::info!(version, "applied schema migration");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CEREMONY: &str = "INSERT INTO ceremonies (ceremony_id, kind, purpose, authenticated, device_id,
        sign_alg, sign_pk, session_id, stepup_target, webauthn_state, satisfied_at, created_at,
        expires_at, created_node, options)
        VALUES (?1, 'stepup', ?2, 1, ?3, 1, ?4, ?5, ?3, X'7B7D', 5, 1, 300001, 'node-a', '{\"o\":1}')";

    /// Migration 8 (D74) rebuilds `ceremonies` to allow the `device_key` step-up purpose: rows
    /// written before survive with every column, the indexes are back, and the CHECK still refuses
    /// unknown purposes (orchestrator 2026-11-24: a test that the migration keeps rows).
    #[test]
    fn migration_8_keeps_ceremonies_and_allows_device_key() {
        let mut c = Connection::open_in_memory().unwrap();
        c.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        migrate_to(&mut c, 7).unwrap();
        assert_eq!(current_version(&c).unwrap(), 7);
        let row = |id: u8, purpose: &str| {
            (
                vec![id; 16],
                purpose.to_owned(),
                vec![2u8; 16],
                vec![3u8; 32],
                vec![4u8; 16],
            )
        };
        for (id, purpose) in [(1, "revoke"), (2, "export")] {
            let r = row(id, purpose);
            c.execute(CEREMONY, rusqlite::params![r.0, r.1, r.2, r.3, r.4])
                .unwrap();
        }
        let r = row(9, "device_key");
        assert!(
            c.execute(CEREMONY, rusqlite::params![r.0, r.1, r.2, r.3, r.4])
                .is_err(),
            "not allowed before migration 8"
        );
        let dump = |c: &Connection| -> Vec<String> {
            let mut st = c
                .prepare(
                    "SELECT quote(ceremony_id), kind, purpose, authenticated, quote(device_id),
                     sign_alg, quote(sign_pk), quote(session_id), quote(stepup_target),
                     quote(webauthn_state), satisfied_at, created_at, expires_at, created_node,
                     options FROM ceremonies ORDER BY ceremony_id",
                )
                .unwrap();
            st.query_map([], |r| {
                let mut out = Vec::new();
                for i in 0..15 {
                    let v: rusqlite::types::Value = r.get(i)?;
                    out.push(format!("{v:?}"));
                }
                Ok(out.join("|"))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
        };
        let before = dump(&c);
        assert_eq!(before.len(), 2);
        migrate(&mut c).unwrap();
        assert_eq!(current_version(&c).unwrap(), LATEST_SCHEMA_VERSION);
        assert_eq!(dump(&c), before, "every row and column kept");
        c.execute(CEREMONY, rusqlite::params![r.0, r.1, r.2, r.3, r.4])
            .unwrap();
        let r = row(10, "no_such_purpose");
        assert!(
            c.execute(CEREMONY, rusqlite::params![r.0, r.1, r.2, r.3, r.4])
                .is_err()
        );
        let indexes: Vec<String> = c
            .prepare("SELECT name FROM sqlite_schema WHERE type = 'index' AND tbl_name = 'ceremonies' AND name NOT LIKE 'sqlite_%' ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            indexes,
            [
                "ceremonies_device",
                "ceremonies_expires",
                "ceremonies_window"
            ]
        );
        // The foreign key to accounts is still enforced.
        assert!(
            c.execute(
                "UPDATE ceremonies SET account_id = X'00000000000000000000000000000001'",
                []
            )
            .is_err()
        );
    }
}
