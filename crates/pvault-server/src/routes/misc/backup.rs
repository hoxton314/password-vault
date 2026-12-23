//! Is the data still being backed up? (D123)
//!
//! `deploy/backup.sh` writes the time of every good snapshot, and of every encrypted copy, into
//! `server_meta` through `pvault-admin backup record`. The server reads them for two things:
//!
//! - [`view`]: the `backup` object of `GET /v1/sync` (api.md §5.2), so the clients can show it.
//! - [`check`]: an alert when the last good backup is older than [`OVERDUE_MS`], at most once per
//!   [`REPEAT_MS`]. It covers what the backup script can't report itself: a timer that never runs, or
//!   a script that fails while its own alert command isn't set up.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rusqlite::Connection;
use serde_json::{Value, json};

use super::push::{self, Alert};
use crate::db::meta;
use crate::error::ApiResult;
use crate::jobs::Job;
use crate::state::AppState;

/// A backup older than this is overdue: one missed night (the backup runs daily) plus half a day.
pub const OVERDUE_MS: i64 = 36 * 3_600_000;
/// The alert repeats at most this often.
pub const REPEAT_MS: i64 = 24 * 3_600_000;

/// `{last_ok_ms, last_encrypted_ms}`, each `null` until such a backup was recorded.
pub fn view(conn: &Connection) -> ApiResult<Value> {
    Ok(json!({
        "last_ok_ms": meta::get_ms(conn, meta::BACKUP_LAST_OK_MS)?,
        "last_encrypted_ms": meta::get_ms(conn, meta::BACKUP_LAST_ENCRYPTED_MS)?,
    }))
}

/// Queues the alert if the last good backup is overdue; returns whether it did. A server without a
/// recorded backup counts from its first account: before that there is nothing to lose.
pub fn check(conn: &Connection, now: i64) -> ApiResult<bool> {
    let last_ok = meta::get_ms(conn, meta::BACKUP_LAST_OK_MS)?;
    let since: Option<i64> = match last_ok {
        Some(t) => Some(t),
        None => conn.query_row("SELECT MIN(created_at) FROM accounts", [], |r| r.get(0))?,
    };
    if since.is_none_or(|t| now - t <= OVERDUE_MS) {
        return Ok(false);
    }
    // A time in the future (the clock went back) doesn't silence the alert.
    if meta::get_ms(conn, meta::BACKUP_ALERTED_MS)?
        .is_some_and(|t| (0..REPEAT_MS).contains(&(now - t)))
    {
        return Ok(false);
    }
    let note = match last_ok {
        Some(t) => format!("Last good backup: {}.", push::format_utc(t)),
        None => "No backup has been recorded yet.".to_owned(),
    };
    tracing::error!(last_ok_ms = last_ok, "the backup is overdue");
    push::enqueue_alert_note(conn, now, Alert::BackupOverdue, None, None, Some(&note))?;
    meta::set_ms(conn, meta::BACKUP_ALERTED_MS, now)?;
    Ok(true)
}

/// [`check`], hourly. The run right at the start is skipped: after a long power cut the backup timer
/// catches up at the same moment, and that backup should count first.
pub fn job() -> Job {
    let starting = AtomicBool::new(true);
    Job::new(
        "backup-overdue",
        Duration::from_secs(3600),
        move |state: AppState| {
            let skip = starting.swap(false, Ordering::Relaxed);
            async move {
                if skip {
                    return;
                }
                let now = state.now();
                if let Err(e) = state.db.write(move |c| check(c, now)).await {
                    tracing::warn!(code = e.code, "backup check failed");
                }
            }
        },
    )
}
