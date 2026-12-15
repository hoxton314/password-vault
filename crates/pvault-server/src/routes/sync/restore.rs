//! What the server does when it finds `server_meta.restore_pending` (api.md §5.2a; review findings 2
//! and 8). The deploy restore script only writes the flag (it can't reach Pushover and shouldn't
//! encode server rules); the server reacts the first time it sees each flag value, at start-up
//! (`main.rs`, before it listens) and from a one-minute job, idempotently:
//!
//! - **Every session ends** (`revoked`). The restored database holds the sessions of the backup's
//!   moment, including ones that were ended, or whose device was revoked, after it.
//! - **Quick unlock is off** for every device (`last_mp_login_at = NULL`): each device needs a full
//!   MP login before it may quick-unlock again (api.md §4.6), so a device revoked after the backup
//!   can't come back with a biometric unlock alone.
//! - **An open recovery is superseded** (`recovery::supersede_open`): one cancelled after the backup
//!   would otherwise be pending again.
//! - Per account an audit row and an account event `restore_pending {restored_at, backup_ts}`; one
//!   Pushover alert.
//!
//! What it can't undo (it doesn't know them): revocations, security-key removals and MP changes made
//! after the backup. `deploy/restore.sh` prints that review list (`pvault-admin restore review`) and
//! the owner repeats them; api.md §5.2a.
//!
//! The handled value is remembered in `server_meta.restore_handled`; the kind 0x02 acknowledgement
//! deletes both keys (and supersedes an open recovery once more, [`on_acknowledged`]).

use pvault_core::encoding::AccountId;
use rusqlite::Connection;
use serde_json::{Value, json};

use crate::db::audit::{self, AuditEntry, Outcome};
use crate::db::sessions::EndReason;
use crate::db::{events, get_id, meta};
use crate::error::ApiResult;
use crate::routes::misc::push::{Alert, enqueue_alert_note, format_utc};

/// What [`on_restore_pending`] did (`None` = nothing to do).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RestoreHandled {
    /// Sessions ended.
    pub sessions: usize,
    /// Devices whose quick unlock was turned off.
    pub devices: usize,
    /// Open recoveries superseded.
    pub recoveries: usize,
}

fn accounts(conn: &Connection) -> ApiResult<Vec<AccountId>> {
    let mut st = conn.prepare("SELECT account_id FROM accounts")?;
    let v = st
        .query_map([], |r| get_id(r, "account_id"))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(v)
}

/// Handles a `restore_pending` flag the server hasn't handled yet (see the module docs). Run inside a
/// transaction. Returns `None` when there is no flag or this value was already handled.
pub fn on_restore_pending(conn: &Connection, now: i64) -> ApiResult<Option<RestoreHandled>> {
    let Some(raw) = meta::get(conn, meta::RESTORE_PENDING)? else {
        return Ok(None);
    };
    if meta::get(conn, meta::RESTORE_HANDLED)?.as_deref() == Some(&raw[..]) {
        return Ok(None);
    }
    let flag: Value = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({}));
    let detail = json!({
        "restored_at": flag.get("restored_at").and_then(Value::as_i64),
        "backup_ts": flag.get("backup_ts").and_then(Value::as_i64),
    });
    let mut out = RestoreHandled {
        sessions: conn.execute(
            "UPDATE sessions SET ended_at = ?1, end_reason = ?2 WHERE ended_at IS NULL",
            rusqlite::params![now, EndReason::Revoked.as_str()],
        )?,
        devices: conn.execute(
            "UPDATE devices SET last_mp_login_at = NULL WHERE last_mp_login_at IS NOT NULL",
            [],
        )?,
        recoveries: 0,
    };
    for account in accounts(conn)? {
        if crate::routes::recovery::supersede_open(conn, &account, now)?.is_some() {
            out.recoveries += 1;
        }
        audit::record(
            conn,
            now,
            &AuditEntry::new("restore_pending", Outcome::Ok)
                .account(account)
                .detail(detail.clone()),
        )?;
        events::record(conn, &account, now, "restore_pending", &detail)?;
    }
    let note = detail
        .get("backup_ts")
        .and_then(Value::as_i64)
        .map(|t| format!("Backup taken {}.", format_utc(t)));
    enqueue_alert_note(
        conn,
        now,
        Alert::RestorePending,
        None,
        None,
        note.as_deref(),
    )?;
    meta::set(conn, meta::RESTORE_HANDLED, &raw)?;
    tracing::warn!(
        sessions = out.sessions,
        devices = out.devices,
        recoveries = out.recoveries,
        "restore_pending: sessions ended, quick unlock off, open recovery superseded"
    );
    Ok(Some(out))
}

/// The kind 0x02 acknowledgement (api.md §5.2a), in the commit's transaction: clears both flags and
/// supersedes a recovery opened since the restore.
pub fn on_acknowledged(conn: &Connection, account: &AccountId, now: i64) -> ApiResult<()> {
    meta::delete(conn, meta::RESTORE_PENDING)?;
    meta::delete(conn, meta::RESTORE_HANDLED)?;
    crate::routes::recovery::supersede_open(conn, account, now)?;
    Ok(())
}
