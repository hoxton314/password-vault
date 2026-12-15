//! The non-request transitions of the recovery state machine (api.md §4.12): expiry, supersession and
//! the 1-h reminder, with their side effects (row update, the recovering device's `recovery` sessions
//! ended, account event, audit row, Pushover). Request handlers call [`settle`] before they look at a
//! row, so a row past `claim_until` or with a stale `recovery_gen` is treated as ended at once, not
//! only after the next job run; the job does the same for rows nobody touches.

use pvault_core::encoding::{AccountId, DeviceId};
use rusqlite::Connection;
use serde_json::{Value, json};

use super::store::{self, EndKind, RecoveryRow, RecoveryState};
use crate::db::audit::{self, AuditEntry, Outcome};
use crate::db::events;
use crate::db::sessions::EndReason;
use crate::error::{ApiError, ApiResult};
use crate::routes::misc::push::{Alert, clean_name, enqueue_alert_note};

/// The reminder goes out this long before `not_before` (api.md §4.12: 1 h).
pub const REMINDER_BEFORE_MS: i64 = 3600 * 1000;
/// Ended rows are kept this long (data-model §5.2: 2 years, like the audit log).
pub const KEEP_CLOSED_MS: i64 = 2 * 365 * 24 * 3600 * 1000;

/// `"2027-01-16 08:00 UTC"` for a time in ms (Pushover text; no time-zone database in the
/// container, so UTC). Civil-from-days after H. Hinnant.
pub fn fmt_utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        sod / 3600,
        (sod % 3600) / 60
    )
}

/// The `409 recovery_cancelled` for a row that is no longer open (`details.reason`, `details.at`).
/// A finished row answers with `reason = "finished"` (api.md §1.7 lists only the three end reasons;
/// a finished row is also "ended", and saying so is clearer than a made-up `expired`).
pub fn ended_error(row: &RecoveryRow) -> ApiError {
    ApiError::conflict(
        "recovery_cancelled",
        "This recovery has ended; start a new one.",
    )
    .with_details(json!({
        "reason": row.state.as_str(),
        "at": row.closed_at(),
    }))
}

/// The `409 recovery_pending` for an open row (`details.recovery_id`, `details.not_before`).
pub fn pending_error(row: &RecoveryRow) -> ApiError {
    ApiError::conflict("recovery_pending", "A recovery is already pending.").with_details(json!({
        "recovery_id": pvault_core::encoding::encode_b64url(&row.recovery_id),
        "not_before": row.not_before,
        "claim_until": row.claim_until,
    }))
}

/// Ends an open row as `kind`, with every side effect, inside the caller's transaction:
/// row → ended, the recovering device's `recovery` sessions ended, account event
/// `recovery_<kind>`, audit row, Pushover. `by` = the cancelling device (cancel only), `by_name` its
/// name. Returns the updated row (unchanged if it wasn't open).
pub fn end_with_effects(
    conn: &Connection,
    row: &RecoveryRow,
    kind: EndKind,
    by: Option<(&DeviceId, &str)>,
    audit_extra: Option<AuditEntry>,
    now: i64,
) -> ApiResult<RecoveryRow> {
    if !store::set_ended(conn, &row.recovery_id, kind, by.map(|b| b.0), now)? {
        return Ok(row.clone());
    }
    let session_reason = match kind {
        EndKind::Cancelled => EndReason::Revoked,
        EndKind::Superseded => EndReason::Revoked,
        EndKind::Expired => EndReason::Expired,
    };
    store::end_recovery_sessions(conn, &row.account_id, &row.device_id, now, session_reason)?;
    let rid = pvault_core::encoding::encode_b64url(&row.recovery_id);
    let started = format!(
        "Started from {} ({}).",
        clean_name(&row.started_node_name),
        clean_name(&row.device_name)
    );
    let (event, detail, alert, device, node, note) = match kind {
        EndKind::Cancelled => {
            let name = by.map_or("an enrolled device", |b| b.1);
            (
                "recovery_cancelled",
                json!({ "recovery_id": rid, "device_name": name }),
                Alert::RecoveryCancelled,
                Some(name),
                None,
                Some(started),
            )
        }
        EndKind::Superseded => (
            "recovery_superseded",
            json!({ "recovery_id": rid }),
            Alert::RecoverySuperseded,
            Some(row.device_name.as_str()),
            Some(row.started_node_name.as_str()),
            None,
        ),
        EndKind::Expired => (
            "recovery_expired",
            json!({ "recovery_id": rid }),
            Alert::RecoveryExpired,
            Some(row.device_name.as_str()),
            Some(row.started_node_name.as_str()),
            None,
        ),
    };
    events::record(conn, &row.account_id, now, event, &detail)?;
    let entry = audit_extra
        .unwrap_or_else(|| AuditEntry::new(event, Outcome::Ok))
        .account(row.account_id)
        .detail(detail);
    audit::record(conn, now, &entry)?;
    enqueue_alert_note(conn, now, alert, device, node, note.as_deref())?;
    let mut out = row.clone();
    out.state = kind.state();
    out.ended_at = Some(now);
    out.ended_by_device = by.map(|b| *b.0);
    Ok(out)
}

/// Why an open row must end now, if it must: past `claim_until` → expired; the account's
/// `recovery_gen` moved on → superseded (the kit no longer verifies anyway, crypto §7.5).
pub fn due_end(row: &RecoveryRow, account_recovery_gen: i64, now: i64) -> Option<EndKind> {
    if !row.state.is_open() {
        None
    } else if now > row.claim_until {
        Some(EndKind::Expired)
    } else if row.recovery_gen != account_recovery_gen {
        Some(EndKind::Superseded)
    } else {
        None
    }
}

/// Applies [`due_end`] (with its side effects) and returns the row as it now stands.
pub fn settle(
    conn: &Connection,
    row: RecoveryRow,
    account_recovery_gen: i64,
    now: i64,
) -> ApiResult<RecoveryRow> {
    match due_end(&row, account_recovery_gen, now) {
        Some(kind) => end_with_effects(conn, &row, kind, None, None, now),
        None => Ok(row),
    }
}

/// For the kit regeneration (api.md §4.13) and the user-key rotation (§4.15): ends the account's open
/// recovery as `superseded`, **in the caller's transaction** (call it in the same transaction that
/// changes `recovery_gen`). Returns the superseded `recovery_id`, if there was one.
pub fn supersede_open(
    conn: &Connection,
    account_id: &AccountId,
    now: i64,
) -> ApiResult<Option<[u8; 16]>> {
    let Some(row) = store::open_for_account(conn, account_id)? else {
        return Ok(None);
    };
    end_with_effects(conn, &row, EndKind::Superseded, None, None, now)?;
    Ok(Some(row.recovery_id))
}

/// `account.recovery` of `GET /v1/sync` (api.md §5.2): `{recovery_id, state, started_at, not_before,
/// claim_until, node_name, device_name, platform}` while a recovery is `pending`/`claimed`, else
/// `null`. Read-only (usable from [`crate::db::Db::read`]): a row that `due_end` would end is
/// reported as `null` already; the job or the next recovery request writes the transition.
pub fn sync_view(conn: &Connection, account_id: &AccountId, now: i64) -> ApiResult<Value> {
    let Some(row) = store::open_for_account(conn, account_id)? else {
        return Ok(Value::Null);
    };
    let Some(gen_now) = crate::db::accounts::get(conn, account_id)?.map(|a| a.recovery_gen) else {
        return Ok(Value::Null);
    };
    if due_end(&row, gen_now, now).is_some() {
        return Ok(Value::Null);
    }
    Ok(json!({
        "recovery_id": pvault_core::encoding::encode_b64url(&row.recovery_id),
        "state": row.state.as_str(),
        "started_at": row.started_at,
        "not_before": row.not_before,
        "claim_until": row.claim_until,
        "node_name": row.started_node_name,
        "device_name": row.device_name,
        "platform": row.platform.as_str(),
    }))
}

/// What one job run did (tests and logs).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct JobReport {
    /// Rows ended as `expired`.
    pub expired: usize,
    /// Rows ended as `superseded`.
    pub superseded: usize,
    /// 1-h reminders sent.
    pub reminded: usize,
    /// Closed rows older than 2 years deleted.
    pub purged: usize,
}

/// One run of the recovery job (in one transaction): expire / supersede open rows, send the 1-h
/// reminder for pending rows inside the last hour of the cool-down, purge old closed rows.
pub fn run_job(conn: &Connection, now: i64) -> ApiResult<JobReport> {
    let mut rep = JobReport::default();
    for row in store::all_open(conn)? {
        let Some(gen_now) =
            crate::db::accounts::get(conn, &row.account_id)?.map(|a| a.recovery_gen)
        else {
            continue;
        };
        match due_end(&row, gen_now, now) {
            Some(kind) => {
                end_with_effects(conn, &row, kind, None, None, now)?;
                match kind {
                    EndKind::Expired => rep.expired += 1,
                    _ => rep.superseded += 1,
                }
            }
            None => {
                if row.state == RecoveryState::Pending
                    && row.reminder_sent_at.is_none()
                    && now >= row.not_before - REMINDER_BEFORE_MS
                    && now < row.not_before
                {
                    enqueue_alert_note(
                        conn,
                        now,
                        Alert::RecoveryReminder,
                        Some(&row.device_name),
                        Some(&row.started_node_name),
                        Some(&format!(
                            "It can complete after {} unless you cancel it.",
                            fmt_utc(row.not_before)
                        )),
                    )?;
                    store::set_reminded(conn, &row.recovery_id, now)?;
                    rep.reminded += 1;
                }
            }
        }
    }
    rep.purged = store::purge_closed_before(conn, now - KEEP_CLOSED_MS)?;
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_format() {
        assert_eq!(fmt_utc(0), "1970-01-01 00:00 UTC");
        // 2027-01-15 08:00:00 UTC = 1_800_000_000 s.
        assert_eq!(fmt_utc(1_800_000_000_000), "2027-01-15 08:00 UTC");
        assert_eq!(fmt_utc(951_782_400_000), "2000-02-29 00:00 UTC");
        assert_eq!(fmt_utc(1_709_164_799_000), "2024-02-28 23:59 UTC");
    }
}
