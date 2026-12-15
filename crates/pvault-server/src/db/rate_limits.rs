//! `rate_limits` (data-model §5.2): persisted failure counters and blocks (TM-R14), so a restart doesn't
//! reset them. The policy (free failures, back-off, caps, alerts) is in [`crate::http::ratelimit`].

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::ApiResult;

/// One counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateRow {
    /// Failures in the current window.
    pub failures: i64,
    /// Window start, ms.
    pub window_start: i64,
    /// Blocked until, ms (0 = not blocked).
    pub blocked_until: i64,
}

/// Reads a counter.
pub fn get(conn: &Connection, key: &str) -> ApiResult<Option<RateRow>> {
    Ok(conn
        .query_row(
            "SELECT failures, window_start, blocked_until FROM rate_limits WHERE key = ?1",
            [key],
            |r| {
                Ok(RateRow {
                    failures: r.get(0)?,
                    window_start: r.get(1)?,
                    blocked_until: r.get(2)?,
                })
            },
        )
        .optional()?)
}

/// Writes a counter.
pub fn put(conn: &Connection, key: &str, row: &RateRow) -> ApiResult<()> {
    conn.execute(
        "INSERT INTO rate_limits (key, failures, window_start, blocked_until) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (key) DO UPDATE SET failures = excluded.failures,
             window_start = excluded.window_start, blocked_until = excluded.blocked_until",
        params![key, row.failures, row.window_start, row.blocked_until],
    )?;
    Ok(())
}

/// Deletes a counter (reset after success).
pub fn delete(conn: &Connection, key: &str) -> ApiResult<()> {
    conn.execute("DELETE FROM rate_limits WHERE key = ?1", [key])?;
    Ok(())
}

/// Housekeeping: deletes counters whose window started before `cutoff` and that aren't blocked.
pub fn delete_stale(conn: &Connection, now: i64, cutoff: i64) -> ApiResult<usize> {
    Ok(conn.execute(
        "DELETE FROM rate_limits WHERE window_start < ?1 AND blocked_until <= ?2",
        params![cutoff, now],
    )?)
}
