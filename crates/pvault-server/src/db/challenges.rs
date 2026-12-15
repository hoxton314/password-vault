//! `challenges` (data-model §5.2): `DeviceSignKP` challenges. Issue / consume logic with the TTLs is in
//! [`crate::auth::challenge`].

use pvault_core::encoding::{AccountId, DeviceId};
use rusqlite::{Connection, OptionalExtension, params};

use super::get_id;
use crate::error::ApiResult;

/// One stored challenge.
#[derive(Debug, Clone)]
pub struct ChallengeRow {
    /// Bound account.
    pub account_id: AccountId,
    /// Bound device.
    pub device_id: DeviceId,
    /// Purpose code (crypto §8.1).
    pub purpose: u8,
    /// Expiry, ms.
    pub expires_at: i64,
    /// Used at, ms.
    pub used_at: Option<i64>,
}

/// Inserts a challenge.
pub fn insert(
    conn: &Connection,
    challenge: &[u8; 32],
    account_id: &AccountId,
    device_id: &DeviceId,
    purpose: u8,
    expires_at: i64,
) -> ApiResult<()> {
    conn.execute(
        "INSERT INTO challenges (challenge, account_id, device_id, purpose, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            &challenge[..],
            &account_id.as_bytes()[..],
            &device_id.as_bytes()[..],
            purpose,
            expires_at
        ],
    )?;
    Ok(())
}

/// Reads a challenge.
pub fn get(conn: &Connection, challenge: &[u8; 32]) -> ApiResult<Option<ChallengeRow>> {
    Ok(conn
        .query_row(
            "SELECT account_id, device_id, purpose, expires_at, used_at FROM challenges WHERE challenge = ?1",
            [&challenge[..]],
            |r| {
                Ok(ChallengeRow {
                    account_id: get_id(r, "account_id")?,
                    device_id: get_id(r, "device_id")?,
                    purpose: r.get("purpose")?,
                    expires_at: r.get("expires_at")?,
                    used_at: r.get("used_at")?,
                })
            },
        )
        .optional()?)
}

/// Marks a challenge used (only if it wasn't). Returns whether this call marked it.
pub fn mark_used(conn: &Connection, challenge: &[u8; 32], now: i64) -> ApiResult<bool> {
    Ok(conn.execute(
        "UPDATE challenges SET used_at = ?2 WHERE challenge = ?1 AND used_at IS NULL",
        params![&challenge[..], now],
    )? == 1)
}

/// Deletes challenges that expired more than `grace_ms` ago (housekeeping).
pub fn delete_expired(conn: &Connection, now: i64, grace_ms: i64) -> ApiResult<usize> {
    let n = conn.execute(
        "DELETE FROM challenges WHERE expires_at < ?1",
        [now - grace_ms],
    )?;
    // Row-71 attestation challenges (migration 0014) go the same way.
    let m = conn.execute(
        "DELETE FROM attest_challenges WHERE expires_at < ?1",
        [now - grace_ms],
    )?;
    Ok(n + m)
}

/// Reserves a challenge for an approval (data-model §20.3): unused again, bound to `approval_id`,
/// living until the approval's expiry; only the approval's finishing call can consume it.
pub fn reserve(
    conn: &Connection,
    challenge: &[u8; 32],
    approval_id: &[u8; 16],
    expires_at: i64,
) -> ApiResult<()> {
    conn.execute(
        "UPDATE challenges SET used_at = NULL, approval_id = ?2, expires_at = ?3 WHERE challenge = ?1",
        rusqlite::params![&challenge[..], &approval_id[..], expires_at],
    )?;
    Ok(())
}

/// The approval a challenge is reserved for, if any.
pub fn reserved_for(conn: &Connection, challenge: &[u8; 32]) -> ApiResult<Option<[u8; 16]>> {
    use rusqlite::OptionalExtension;
    let v: Option<Option<Vec<u8>>> = conn
        .query_row(
            "SELECT approval_id FROM challenges WHERE challenge = ?1",
            [&challenge[..]],
            |r| r.get(0),
        )
        .optional()?;
    Ok(v.flatten().and_then(|b| b.try_into().ok()))
}
