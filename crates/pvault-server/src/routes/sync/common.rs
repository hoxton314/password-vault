//! Helpers shared by the sync handlers: hashing new secrets off the DB lock, the `restore_pending`
//! write block, audit + event + Pushover in one call. Superseding an open recovery is
//! [`crate::routes::recovery::supersede_open`] (one implementation, called in the same transaction).

use pvault_core::kdf::server::AuthHashError;
use pvault_core::rng::OsRng;
use rusqlite::Connection;
use serde_json::{Value, json};

use crate::auth::session::SessionCtx;
use crate::db::audit::{self, AuditEntry, Outcome};
use crate::db::{devices, events, meta};
use crate::error::{ApiError, ApiResult};
use crate::routes::misc::push::{Alert, enqueue_alert};
use crate::state::AppState;

/// Runs a server-side Argon2id (`AuthHash` / `RecoveryAuthHash` of a new key) on the blocking pool,
/// outside any transaction, within the KDF concurrency limit. The key moves into the closure and is
/// dropped (zeroized) there.
pub async fn hash_new_secret<F>(state: &AppState, f: F) -> ApiResult<String>
where
    F: FnOnce(&mut OsRng) -> Result<String, AuthHashError> + Send + 'static,
{
    let _permit = state
        .kdf_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::unavailable())?;
    let r = tokio::task::spawn_blocking(move || f(&mut OsRng))
        .await
        .map_err(|_| ApiError::internal())?;
    r.map_err(|e| match e {
        AuthHashError::OutOfMemory => ApiError::unavailable(),
        _ => {
            tracing::error!("hashing a new secret failed");
            ApiError::internal()
        }
    })
}

/// `403 forbidden` (`details.reason = "restore_pending"`) while the deploy restore script's flag is
/// set: nothing may be written on top of an unacknowledged restore (api.md §5.2a, crypto §5.5).
pub fn refuse_if_restore_pending(conn: &Connection) -> ApiResult<()> {
    if meta::restore_pending(conn)?.is_some() {
        return Err(ApiError::forbidden().with_details(json!({ "reason": "restore_pending" })));
    }
    Ok(())
}

/// The device's display name for alerts (fixed template text, never secrets).
pub fn device_name(conn: &Connection, ctx: &SessionCtx) -> ApiResult<String> {
    Ok(devices::get(conn, &ctx.device_id)?
        .map(|d| d.name)
        .unwrap_or_else(|| "an unknown device".to_owned()))
}

/// An operation's trace: an `ok` audit row, optionally an account event (TM-R16) and a Pushover alert
/// (its fixed template with the device's name and node, api.md §7.2).
pub fn record_ok(
    conn: &Connection,
    ctx: &SessionCtx,
    now: i64,
    event: &str,
    detail: Value,
    account_event: bool,
    push: Option<Alert>,
) -> ApiResult<()> {
    audit::record(
        conn,
        now,
        &AuditEntry::new(event, Outcome::Ok)
            .account(ctx.account_id)
            .device(ctx.device_id)
            .session(ctx.session_id)
            .node(&ctx.node)
            .detail(detail.clone()),
    )?;
    if account_event {
        events::record(conn, &ctx.account_id, now, event, &detail)?;
    }
    if let Some(alert) = push {
        let name = device_name(conn, ctx)?;
        enqueue_alert(conn, now, alert, Some(&name), Some(&ctx.node.node_name))?;
    }
    Ok(())
}
