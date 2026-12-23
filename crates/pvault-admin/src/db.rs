//! Database operations of the deploy scripts. All run as the server's uid (`runuser -u pvault`), so
//! root never creates a `-wal`/`-shm` next to a database, and a crafted database from an untrusted
//! archive is only ever parsed without root.

use std::path::Path;

use pvault_server::db::{audit, meta};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::{Value, json};

use crate::{AdminResult, hex};

/// Opens an existing database read-write (never creates one), with a busy timeout for a live server.
pub fn open_existing(path: &Path) -> AdminResult<Connection> {
    let c = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    c.busy_timeout(std::time::Duration::from_secs(30))
        .map_err(|e| format!("busy_timeout: {e}"))?;
    Ok(c)
}

pub(crate) fn has_table(c: &Connection, name: &str) -> AdminResult<bool> {
    c.query_row(
        "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1",
        [name],
        |_| Ok(()),
    )
    .optional()
    .map(|o| o.is_some())
    .map_err(|e| format!("sqlite_schema: {e}"))
}

/// `server_meta.schema_version` (0 for an empty or pre-migration database).
pub fn schema_version(c: &Connection) -> AdminResult<u32> {
    if !has_table(c, "server_meta")? {
        return Ok(0);
    }
    let v = meta::get(c, "schema_version").map_err(|e| format!("server_meta: {}", e.code))?;
    Ok(v.and_then(|b| std::str::from_utf8(&b).ok()?.parse().ok())
        .unwrap_or(0))
}

/// Whether sign-up is closed for good: `signup_closed = 1` or any account exists (D41).
pub fn signup_closed(c: &Connection) -> AdminResult<bool> {
    let mut closed = has_table(c, "server_meta")?
        && meta::signup_closed(c).map_err(|e| format!("server_meta: {}", e.code))?;
    if has_table(c, "accounts")? {
        let any: bool = c
            .query_row("SELECT EXISTS (SELECT 1 FROM accounts)", [], |r| r.get(0))
            .map_err(|e| format!("accounts: {e}"))?;
        closed |= any;
    }
    Ok(closed)
}

/// `db query <db> <name>`: the fixed queries `setup.sh` needs. A missing database answers like an
/// empty one (`0`).
pub fn query(path: &Path, name: &str) -> AdminResult<String> {
    if !path.exists() {
        return Ok("0".into());
    }
    let c = open_existing(path)?;
    match name {
        "signup-closed" => Ok(if signup_closed(&c)? { "1" } else { "0" }.into()),
        "schema-version" => Ok(schema_version(&c)?.to_string()),
        other => Err(format!(
            "unknown query '{other}' (signup-closed | schema-version)"
        )),
    }
}

/// `PRAGMA integrity_check` = `ok`.
pub fn integrity_ok(c: &Connection) -> AdminResult<()> {
    let mut st = c
        .prepare("PRAGMA integrity_check")
        .map_err(|e| format!("integrity_check: {e}"))?;
    let rows: Vec<String> = st
        .query_map([], |r| r.get(0))
        .map_err(|e| format!("integrity_check: {e}"))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("integrity_check: {e}"))?;
    if rows == ["ok"] {
        Ok(())
    } else {
        Err(format!(
            "integrity_check failed: {}",
            rows.iter().take(5).cloned().collect::<Vec<_>>().join("; ")
        ))
    }
}

/// `db check <db>`: integrity check of a database that must already exist.
pub fn check(path: &Path) -> AdminResult<()> {
    if !path.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    integrity_ok(&open_existing(path)?)
}

/// `db backup <live> <out> --backup-ts MS --source PATH`: a consistent copy of the live database while
/// the server runs (`VACUUM INTO`, one read transaction), then on the copy: `integrity_check`,
/// rollback-journal mode (one self-contained file), and the snapshot's `backup.json`:
/// `{format: 2, backup_ts, source, schema_version, audit_head: {id, hash} | null}`. `audit_head` is
/// the audit chain's anchor outside the database (review finding 9). `out` must not exist.
pub fn backup(live: &Path, out: &Path, backup_ts: i64, source: &str) -> AdminResult<Value> {
    if out.exists() {
        return Err(format!("{} already exists", out.display()));
    }
    let src = open_existing(live)?;
    let target = out
        .to_str()
        .ok_or_else(|| "output path is not UTF-8".to_owned())?;
    src.execute("VACUUM INTO ?1", [target])
        .map_err(|e| format!("VACUUM INTO: {e}"))?;
    drop(src);
    let dst = open_existing(out)?;
    integrity_ok(&dst)?;
    let mode: String = dst
        .query_row("PRAGMA journal_mode = DELETE", [], |r| r.get(0))
        .map_err(|e| format!("journal_mode: {e}"))?;
    if !mode.eq_ignore_ascii_case("delete") {
        return Err(format!("journal_mode is {mode}, not delete"));
    }
    let schema = schema_version(&dst)?;
    let head = if has_table(&dst, "audit_log")? {
        audit::head(&dst).map_err(|e| format!("audit head: {}", e.code))?
    } else {
        None
    };
    Ok(json!({
        "format": 2,
        "backup_ts": backup_ts,
        "source": source,
        "schema_version": schema,
        "audit_head": head.map(|(id, h)| json!({ "id": id, "hash": hex(&h) })),
    }))
}

/// `backup record <db> [--ok-ms MS] [--encrypted-ms MS] [--replaced <db>]` (D123): the time of the last
/// good snapshot and of the last one with an encrypted copy, in the server's own database, where the
/// server and its clients look (`routes::misc::backup`). The database may be live. After a restore the
/// recorded times are as old as the backup, although later backups exist: `replaced` (the database
/// that was moved aside) gives its times where they are later, ignoring any that lie after `now`.
pub fn record_backup(
    path: &Path,
    ok_ms: Option<i64>,
    encrypted_ms: Option<i64>,
    replaced: Option<&Path>,
    now: i64,
) -> AdminResult<()> {
    let e = |e: pvault_server::ApiError| format!("server_meta: {}", e.code);
    let c = open_existing(path)?;
    if schema_version(&c)? == 0 {
        return Err("not a server database".into());
    }
    let keys = [
        (meta::BACKUP_LAST_OK_MS, ok_ms),
        (meta::BACKUP_LAST_ENCRYPTED_MS, encrypted_ms),
    ];
    let mut set = Vec::new();
    if let Some(p) = replaced {
        let old = open_existing(p)?;
        for (key, given) in keys {
            let here = meta::get_ms(&c, key).map_err(e)?;
            let there = meta::get_ms(&old, key)
                .map_err(e)?
                .filter(|t| *t <= now && here.is_none_or(|h| *t > h));
            set.push((key, given.max(there)));
        }
    } else {
        set.extend(keys);
    }
    let tx = c
        .unchecked_transaction()
        .map_err(|e| format!("transaction: {e}"))?;
    for (key, ms) in set {
        if let Some(ms) = ms {
            meta::set_ms(&tx, key, ms).map_err(e)?;
        }
    }
    tx.commit().map_err(|e| format!("commit: {e}"))
}

/// `backup.json` of a snapshot: the fields `restore.sh` and `backup.sh` read (and `check-head` of an
/// `audit check` report).
pub fn backup_info(path: &Path, field: &str) -> AdminResult<String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if text.len() > 64 * 1024 {
        return Err("backup.json is too large".into());
    }
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("backup.json: {e}"))?;
    match field {
        "backup-ts" => v
            .get("backup_ts")
            .and_then(Value::as_i64)
            .filter(|t| *t > 0)
            .map(|t| t.to_string())
            .ok_or_else(|| "backup.json has no backup_ts".into()),
        "schema-version" => Ok(v
            .get("schema_version")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .to_string()),
        // `<id> <hash>` or nothing (no anchor: an older backup, or an empty audit log).
        // `check-head`: the same of `audit check`'s output (`head`), so backup.sh can compare the
        // anchor it records with the head of the copy it checked (audit run 1, C7).
        "audit-anchor" | "check-head" => Ok(v
            .get(if field == "audit-anchor" {
                "audit_head"
            } else {
                "head"
            })
            .filter(|h| !h.is_null())
            .and_then(|h| {
                let id = h.get("id")?.as_i64()?;
                let hash = h.get("hash")?.as_str()?;
                crate::unhex32(hash).ok()?;
                Some(format!("{id} {hash}"))
            })
            .unwrap_or_default()),
        other => Err(format!(
            "unknown field '{other}' (backup-ts | schema-version | audit-anchor | check-head)"
        )),
    }
}
