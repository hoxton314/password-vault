//! `idempotency` (data-model §5.2, api.md §1.6): stored responses of retried writes, 24 h. The logic is
//! in [`crate::http::idempotency`].

use pvault_core::encoding::AccountId;
use rusqlite::{Connection, OptionalExtension, params};

use super::get_array;
use crate::error::ApiResult;

/// How long a stored response is kept (24 h).
pub const KEEP_MS: i64 = 24 * 3600 * 1000;

/// A stored response.
#[derive(Debug, Clone)]
pub struct StoredResponse {
    /// SHA-256 of the request (method, path, device-op headers, body).
    pub request_hash: [u8; 32],
    /// HTTP status.
    pub status: u16,
    /// Response body (JSON or empty).
    pub response: Vec<u8>,
    /// Stored at, ms.
    pub created_at: i64,
}

/// The stored response for `(key, account)`, if younger than 24 h.
pub fn get(
    conn: &Connection,
    key: &str,
    account_id: &AccountId,
    now: i64,
) -> ApiResult<Option<StoredResponse>> {
    Ok(conn
        .query_row(
            "SELECT request_hash, status, response, created_at FROM idempotency
             WHERE key = ?1 AND account_id = ?2 AND created_at > ?3",
            params![key, &account_id.as_bytes()[..], now - KEEP_MS],
            |r| {
                Ok(StoredResponse {
                    request_hash: get_array(r, "request_hash")?,
                    status: r.get("status")?,
                    response: r.get("response")?,
                    created_at: r.get("created_at")?,
                })
            },
        )
        .optional()?)
}

/// Stores a response (replacing an expired one with the same key).
pub fn put(
    conn: &Connection,
    key: &str,
    account_id: &AccountId,
    s: &StoredResponse,
) -> ApiResult<()> {
    conn.execute(
        "INSERT INTO idempotency (key, account_id, request_hash, status, response, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (key, account_id) DO UPDATE SET request_hash = excluded.request_hash,
             status = excluded.status, response = excluded.response, created_at = excluded.created_at",
        params![key, &account_id.as_bytes()[..], &s.request_hash[..], s.status, s.response, s.created_at],
    )?;
    Ok(())
}

/// Housekeeping: deletes rows older than 24 h.
pub fn delete_old(conn: &Connection, now: i64) -> ApiResult<usize> {
    Ok(conn.execute(
        "DELETE FROM idempotency WHERE created_at <= ?1",
        [now - KEEP_MS],
    )?)
}
