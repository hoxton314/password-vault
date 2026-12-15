//! `account_events` (data-model §5.2): notifications every device sees at its next sync (TM-R16).
//! `kind` ⊂ audit events; `detail` JSON, non-secret.

use pvault_core::encoding::AccountId;
use rusqlite::{Connection, params};
use serde_json::Value;

use crate::error::ApiResult;

/// One event.
#[derive(Debug, Clone)]
pub struct EventRow {
    /// Cursor.
    pub id: i64,
    /// Time, ms.
    pub ts: i64,
    /// Kind.
    pub kind: String,
    /// Detail JSON text.
    pub detail: String,
}

/// Appends an event; returns its id.
pub fn record(
    conn: &Connection,
    account_id: &AccountId,
    now: i64,
    kind: &str,
    detail: &Value,
) -> ApiResult<i64> {
    conn.execute(
        "INSERT INTO account_events (account_id, ts, kind, detail) VALUES (?1, ?2, ?3, ?4)",
        params![&account_id.as_bytes()[..], now, kind, detail.to_string()],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Events of the account with `id > after`, oldest first, at most `limit`.
pub fn list_after(
    conn: &Connection,
    account_id: &AccountId,
    after: i64,
    limit: u32,
) -> ApiResult<Vec<EventRow>> {
    let mut st = conn.prepare(
        "SELECT id, ts, kind, detail FROM account_events WHERE account_id = ?1 AND id > ?2 ORDER BY id LIMIT ?3",
    )?;
    let rows = st
        .query_map(params![&account_id.as_bytes()[..], after, limit], |r| {
            Ok(EventRow {
                id: r.get(0)?,
                ts: r.get(1)?,
                kind: r.get(2)?,
                detail: r.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}
