//! `push_outbox` (data-model §5.2): Pushover alerts (TM-R13). Text is fixed templates with device and
//! node names, never secrets. Rows are written in the same transaction as the event they report; a
//! background job sends them (OPEN-API-6: the server calls Pushover itself).

use rusqlite::{Connection, params};

use crate::error::ApiResult;

/// Pushover priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priority {
    /// 0.
    Normal,
    /// 1 (recovery events, D34).
    High,
}

impl Priority {
    /// Pushover's integer.
    pub const fn value(self) -> i64 {
        match self {
            Self::Normal => 0,
            Self::High => 1,
        }
    }
}

/// One pending message.
#[derive(Debug, Clone)]
pub struct PushRow {
    /// Row id.
    pub id: i64,
    /// Created, ms.
    pub created_at: i64,
    /// Priority value.
    pub priority: i64,
    /// Title.
    pub title: String,
    /// Message.
    pub message: String,
    /// Attempts so far.
    pub attempts: i64,
}

/// Queues an alert.
pub fn enqueue(
    conn: &Connection,
    now: i64,
    priority: Priority,
    title: &str,
    message: &str,
) -> ApiResult<i64> {
    conn.execute(
        "INSERT INTO push_outbox (created_at, priority, title, message) VALUES (?1, ?2, ?3, ?4)",
        params![now, priority.value(), title, message],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Unsent messages, oldest first.
pub fn pending(conn: &Connection, limit: u32) -> ApiResult<Vec<PushRow>> {
    let mut st = conn.prepare(
        "SELECT id, created_at, priority, title, message, attempts FROM push_outbox
         WHERE sent_at IS NULL ORDER BY id LIMIT ?1",
    )?;
    let rows = st
        .query_map([limit], |r| {
            Ok(PushRow {
                id: r.get(0)?,
                created_at: r.get(1)?,
                priority: r.get(2)?,
                title: r.get(3)?,
                message: r.get(4)?,
                attempts: r.get(5)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Marks a message sent.
pub fn mark_sent(conn: &Connection, id: i64, now: i64) -> ApiResult<()> {
    conn.execute(
        "UPDATE push_outbox SET sent_at = ?2 WHERE id = ?1",
        params![id, now],
    )?;
    Ok(())
}

/// Counts a failed attempt.
pub fn mark_attempt(conn: &Connection, id: i64) -> ApiResult<()> {
    conn.execute(
        "UPDATE push_outbox SET attempts = attempts + 1 WHERE id = ?1",
        [id],
    )?;
    Ok(())
}
