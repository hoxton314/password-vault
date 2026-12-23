//! `server_meta` (data-model §5.2): key/value, values are BLOBs.
//!
//! Keys: `schema_version`, `decoy_secret` (32 B), `setup_token_hash` (32 B), `signup_closed` (`1`),
//! `restore_pending` (JSON `{restored_at, backup_ts}`, set only by the deploy restore script),
//! `restore_handled` (the `restore_pending` value the server has already reacted to,
//! `routes::sync::restore`), `backup_last_ok_ms` / `backup_last_encrypted_ms` (written by the deploy
//! backup script through `pvault-admin`) and `backup_alerted_ms` (`routes::misc::backup`), the last
//! three as decimal text.

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::ApiResult;

/// `decoy_secret`: HMAC key for pre-login decoys (crypto §2.4).
pub const DECOY_SECRET: &str = "decoy_secret";
/// `setup_token_hash`: SHA-256 of the one-time sign-up token (D41).
pub const SETUP_TOKEN_HASH: &str = "setup_token_hash";
/// `signup_closed`: `1` once the first account exists; never reset by the API.
pub const SIGNUP_CLOSED: &str = "signup_closed";
/// `restore_pending`: JSON, set by the restore script, cleared by the kind 0x02 `account/commit`.
pub const RESTORE_PENDING: &str = "restore_pending";
/// `restore_handled`: the `restore_pending` value whose start-up effects already ran (sessions ended,
/// quick unlock off, recovery superseded, alert); deleted with `restore_pending` at the acknowledgement.
pub const RESTORE_HANDLED: &str = "restore_handled";
/// `backup_last_ok_ms`: when the last snapshot that passed its checks was taken (D123).
pub const BACKUP_LAST_OK_MS: &str = "backup_last_ok_ms";
/// `backup_last_encrypted_ms`: the same for the last snapshot that also got its encrypted copy.
pub const BACKUP_LAST_ENCRYPTED_MS: &str = "backup_last_encrypted_ms";
/// `backup_alerted_ms`: when the server last said that the backup is overdue.
pub const BACKUP_ALERTED_MS: &str = "backup_alerted_ms";

/// Reads a value.
pub fn get(conn: &Connection, key: &str) -> ApiResult<Option<Vec<u8>>> {
    Ok(conn
        .query_row("SELECT value FROM server_meta WHERE key = ?1", [key], |r| {
            r.get(0)
        })
        .optional()?)
}

/// Writes (inserts or replaces) a value.
pub fn set(conn: &Connection, key: &str, value: &[u8]) -> ApiResult<()> {
    conn.execute(
        "INSERT INTO server_meta (key, value) VALUES (?1, ?2)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

/// Deletes a value.
pub fn delete(conn: &Connection, key: &str) -> ApiResult<()> {
    conn.execute("DELETE FROM server_meta WHERE key = ?1", [key])?;
    Ok(())
}

/// Reads a time in ms (decimal text; anything else reads as none).
pub fn get_ms(conn: &Connection, key: &str) -> ApiResult<Option<i64>> {
    Ok(get(conn, key)?.and_then(|v| std::str::from_utf8(&v).ok()?.parse().ok()))
}

/// Writes a time in ms.
pub fn set_ms(conn: &Connection, key: &str, ms: i64) -> ApiResult<()> {
    set(conn, key, ms.to_string().as_bytes())
}

/// The 32-byte decoy secret (created at start-up, [`ensure_startup_rows`]).
pub fn decoy_secret(conn: &Connection) -> ApiResult<Option<[u8; 32]>> {
    Ok(get(conn, DECOY_SECRET)?.and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok()))
}

/// Whether sign-up is closed (`signup_closed = 1`).
pub fn signup_closed(conn: &Connection) -> ApiResult<bool> {
    Ok(get(conn, SIGNUP_CLOSED)?.is_some_and(|v| v == b"1"))
}

/// `signup_open` of `/v1/meta` (api.md §7.3): no account exists, sign-up isn't closed and a setup-token
/// hash is stored.
pub fn signup_open(conn: &Connection) -> ApiResult<bool> {
    let any_account: bool =
        conn.query_row("SELECT EXISTS (SELECT 1 FROM accounts)", [], |r| r.get(0))?;
    Ok(!any_account && !signup_closed(conn)? && get(conn, SETUP_TOKEN_HASH)?.is_some())
}

/// `restore_pending` as JSON, if set (an unparsable value is reported as `{}` so it still blocks).
pub fn restore_pending(conn: &Connection) -> ApiResult<Option<serde_json::Value>> {
    Ok(get(conn, RESTORE_PENDING)?
        .map(|v| serde_json::from_slice(&v).unwrap_or_else(|_| serde_json::json!({}))))
}

/// Start-up rows: a fresh `decoy_secret` if none, and the setup-token hash from the config if no
/// account exists and sign-up isn't closed (api.md §3, D41).
pub fn ensure_startup_rows(
    conn: &Connection,
    new_decoy_secret: [u8; 32],
    setup_token_hash: Option<[u8; 32]>,
) -> ApiResult<()> {
    if decoy_secret(conn)?.is_none() {
        set(conn, DECOY_SECRET, &new_decoy_secret)?;
    }
    if let Some(h) = setup_token_hash {
        let any_account: bool =
            conn.query_row("SELECT EXISTS (SELECT 1 FROM accounts)", [], |r| r.get(0))?;
        if !any_account && !signup_closed(conn)? {
            set(conn, SETUP_TOKEN_HASH, &h)?;
        }
    }
    Ok(())
}
