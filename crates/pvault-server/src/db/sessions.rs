//! `sessions` (data-model §5.2). The token itself is never stored, only `SHA-256(secret)`.
//! The token logic (format, issue, verify, refresh) is in [`crate::auth::session`].

use pvault_core::device::SessionId;
use pvault_core::encoding::{AccountId, DeviceId};
use rusqlite::{Connection, OptionalExtension, Row, params};

use super::{get_array, get_id};
use crate::error::ApiResult;

/// `sessions.kind` (api.md §4.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    /// MP login on a native app, the extension or the CLI (also sign-up and enrolment).
    Mp,
    /// Quick unlock; restricted (api.md §4.8a).
    Unlock,
    /// Recovery claim; only `recover/finish`, sync and vault reads (api.md §4.7).
    Recovery,
    /// Web viewer (cookie only, read-only role).
    Web,
}

impl SessionKind {
    /// Stored / API string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mp => "mp",
            Self::Unlock => "unlock",
            Self::Recovery => "recovery",
            Self::Web => "web",
        }
    }

    /// Parses the stored string.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "mp" => Some(Self::Mp),
            "unlock" => Some(Self::Unlock),
            "recovery" => Some(Self::Recovery),
            "web" => Some(Self::Web),
            _ => None,
        }
    }
}

/// `sessions.end_reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    /// The client locked.
    Lock,
    /// The client logged out.
    Logout,
    /// The device was revoked.
    Revoked,
    /// The MP changed on another device.
    MpChanged,
    /// A recovery finished.
    Recovery,
    /// Expired (housekeeping).
    Expired,
}

impl EndReason {
    /// Stored / API string (`details.reason` of `session_ended`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lock => "lock",
            Self::Logout => "logout",
            Self::Revoked => "revoked",
            Self::MpChanged => "mp_changed",
            Self::Recovery => "recovery",
            Self::Expired => "expired",
        }
    }

    /// Parses the stored string.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "lock" => Some(Self::Lock),
            "logout" => Some(Self::Logout),
            "revoked" => Some(Self::Revoked),
            "mp_changed" => Some(Self::MpChanged),
            "recovery" => Some(Self::Recovery),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }
}

/// One `sessions` row (without the token hash).
#[derive(Debug, Clone)]
pub struct SessionRow {
    /// `session_id`.
    pub session_id: SessionId,
    /// Account.
    pub account_id: AccountId,
    /// Device (for `recovery`, the recovering device, not yet a `devices` row).
    pub device_id: DeviceId,
    /// Kind.
    pub kind: SessionKind,
    /// Bound node (tailscale-gate §2.1).
    pub node_stable_id: String,
    /// Created, ms.
    pub created_at: i64,
    /// Last used, ms (updated at most once a minute).
    pub last_used_at: i64,
    /// Token TTL end (5 min, extended by refresh).
    pub token_expires_at: i64,
    /// Absolute end.
    pub absolute_expires_at: i64,
    /// Step-up: when the assertion verified.
    pub stepup_at: Option<i64>,
    /// Step-up purpose (api.md §4.9 name).
    pub stepup_purpose: Option<String>,
    /// Step-up credential.
    pub stepup_credential: Option<Vec<u8>>,
    /// Step-up target (device-op `target` bytes).
    pub stepup_target: Option<Vec<u8>>,
    /// Ended at, ms.
    pub ended_at: Option<i64>,
    /// Why it ended.
    pub end_reason: Option<EndReason>,
}

const COLS: &str = "session_id, account_id, device_id, kind, peer_key AS node_stable_id, created_at, last_used_at, \
     token_expires_at, absolute_expires_at, stepup_at, stepup_purpose, stepup_credential, stepup_target, \
     ended_at, end_reason";

fn bad(col: &'static str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, col.into())
}

fn from_row(r: &Row<'_>) -> rusqlite::Result<SessionRow> {
    let kind: String = r.get("kind")?;
    let reason: Option<String> = r.get("end_reason")?;
    Ok(SessionRow {
        session_id: get_id(r, "session_id")?,
        account_id: get_id(r, "account_id")?,
        device_id: get_id(r, "device_id")?,
        kind: SessionKind::parse(&kind).ok_or_else(|| bad("sessions.kind"))?,
        node_stable_id: r.get("node_stable_id")?,
        created_at: r.get("created_at")?,
        last_used_at: r.get("last_used_at")?,
        token_expires_at: r.get("token_expires_at")?,
        absolute_expires_at: r.get("absolute_expires_at")?,
        stepup_at: r.get("stepup_at")?,
        stepup_purpose: r.get("stepup_purpose")?,
        stepup_credential: r.get("stepup_credential")?,
        stepup_target: r.get("stepup_target")?,
        ended_at: r.get("ended_at")?,
        end_reason: match reason {
            None => None,
            Some(s) => Some(EndReason::parse(&s).ok_or_else(|| bad("sessions.end_reason"))?),
        },
    })
}

/// Inserts a session row.
pub fn insert(conn: &Connection, s: &SessionRow, token_hash: &[u8; 32]) -> ApiResult<()> {
    conn.execute(
        "INSERT INTO sessions (session_id, token_hash, account_id, device_id, kind, peer_key,
             created_at, last_used_at, token_expires_at, absolute_expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            &s.session_id.as_bytes()[..],
            &token_hash[..],
            &s.account_id.as_bytes()[..],
            &s.device_id.as_bytes()[..],
            s.kind.as_str(),
            s.node_stable_id,
            s.created_at,
            s.last_used_at,
            s.token_expires_at,
            s.absolute_expires_at,
        ],
    )?;
    Ok(())
}

/// The session whose `token_hash` this is, with its stored `session_id` checked against the token's.
pub fn get_by_token_hash(
    conn: &Connection,
    token_hash: &[u8; 32],
) -> ApiResult<Option<SessionRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLS} FROM sessions WHERE token_hash = ?1"),
            [&token_hash[..]],
            from_row,
        )
        .optional()?)
}

/// The session with this id.
pub fn get(conn: &Connection, session_id: &SessionId) -> ApiResult<Option<SessionRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLS} FROM sessions WHERE session_id = ?1"),
            [&session_id.as_bytes()[..]],
            from_row,
        )
        .optional()?)
}

/// Replaces the token (refresh): new hash and TTL; the old token stops working at once.
pub fn rotate_token(
    conn: &Connection,
    session_id: &SessionId,
    token_hash: &[u8; 32],
    token_expires_at: i64,
    now: i64,
) -> ApiResult<()> {
    conn.execute(
        "UPDATE sessions SET token_hash = ?2, token_expires_at = ?3, last_used_at = ?4 WHERE session_id = ?1",
        params![&session_id.as_bytes()[..], &token_hash[..], token_expires_at, now],
    )?;
    Ok(())
}

/// Updates `last_used_at` if older than a minute.
pub fn touch(conn: &Connection, session_id: &SessionId, now: i64) -> ApiResult<()> {
    conn.execute(
        "UPDATE sessions SET last_used_at = ?2 WHERE session_id = ?1 AND last_used_at <= ?2 - 60000",
        params![&session_id.as_bytes()[..], now],
    )?;
    Ok(())
}

/// Ends one session (no-op if already ended).
pub fn end(
    conn: &Connection,
    session_id: &SessionId,
    now: i64,
    reason: EndReason,
) -> ApiResult<()> {
    conn.execute(
        "UPDATE sessions SET ended_at = ?2, end_reason = ?3 WHERE session_id = ?1 AND ended_at IS NULL",
        params![&session_id.as_bytes()[..], now, reason.as_str()],
    )?;
    Ok(())
}

/// Ends every open session of a device.
pub fn end_for_device(
    conn: &Connection,
    device_id: &DeviceId,
    now: i64,
    reason: EndReason,
) -> ApiResult<usize> {
    Ok(conn.execute(
        "UPDATE sessions SET ended_at = ?2, end_reason = ?3 WHERE device_id = ?1 AND ended_at IS NULL",
        params![&device_id.as_bytes()[..], now, reason.as_str()],
    )?)
}

/// Ends every open session of the device except `keep` (D74: the sessions opened with a replaced
/// key).
pub fn end_for_device_except(
    conn: &Connection,
    device_id: &DeviceId,
    keep: &SessionId,
    now: i64,
    reason: EndReason,
) -> ApiResult<usize> {
    Ok(conn.execute(
        "UPDATE sessions SET ended_at = ?2, end_reason = ?3
         WHERE device_id = ?1 AND session_id != ?4 AND ended_at IS NULL",
        params![
            &device_id.as_bytes()[..],
            now,
            reason.as_str(),
            &keep.as_bytes()[..]
        ],
    )?)
}

/// Ends every open session of the account except `keep` (if given).
pub fn end_for_account_except(
    conn: &Connection,
    account_id: &AccountId,
    keep: Option<&SessionId>,
    now: i64,
    reason: EndReason,
) -> ApiResult<usize> {
    Ok(conn.execute(
        "UPDATE sessions SET ended_at = ?3, end_reason = ?4
         WHERE account_id = ?1 AND ended_at IS NULL AND (?2 IS NULL OR session_id != ?2)",
        params![
            &account_id.as_bytes()[..],
            keep.map(|k| &k.as_bytes()[..]),
            now,
            reason.as_str()
        ],
    )?)
}

/// Stores a verified step-up on the session (api.md §4.9), replacing any earlier one.
pub fn set_stepup(
    conn: &Connection,
    session_id: &SessionId,
    at: i64,
    purpose: &str,
    credential_id: &[u8],
    target: Option<&[u8]>,
) -> ApiResult<()> {
    conn.execute(
        "UPDATE sessions SET stepup_at = ?2, stepup_purpose = ?3, stepup_credential = ?4, stepup_target = ?5
         WHERE session_id = ?1",
        params![&session_id.as_bytes()[..], at, purpose, credential_id, target],
    )?;
    Ok(())
}

/// Adds the derived-challenge nonce and the verified assertion (JSON) to the step-up record just set
/// (crypto §8.2, api.md §19.4). A record set without them (tests, ceremonies begun before the
/// upgrade) has neither.
pub fn set_stepup_evidence(
    conn: &Connection,
    session_id: &SessionId,
    nonce: Option<&[u8; 32]>,
    assertion: &str,
) -> ApiResult<()> {
    conn.execute(
        "UPDATE sessions SET stepup_nonce = ?2, stepup_assertion = ?3 WHERE session_id = ?1",
        params![&session_id.as_bytes()[..], nonce.map(|n| &n[..]), assertion],
    )?;
    Ok(())
}

/// The step-up record's nonce and assertion JSON, if it has them.
pub fn stepup_evidence(
    conn: &Connection,
    session_id: &SessionId,
) -> ApiResult<Option<(Option<Vec<u8>>, String)>> {
    let row: Option<(Option<Vec<u8>>, Option<String>)> = conn
        .query_row(
            "SELECT stepup_nonce, stepup_assertion FROM sessions WHERE session_id = ?1",
            [&session_id.as_bytes()[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(row.and_then(|(n, a)| a.map(|a| (n, a))))
}

/// Clears the step-up record (consumed, single use).
pub fn clear_stepup(conn: &Connection, session_id: &SessionId) -> ApiResult<()> {
    conn.execute(
        "UPDATE sessions SET stepup_at = NULL, stepup_purpose = NULL, stepup_credential = NULL, stepup_target = NULL,
                stepup_nonce = NULL, stepup_assertion = NULL
         WHERE session_id = ?1",
        [&session_id.as_bytes()[..]],
    )?;
    Ok(())
}

/// Reads the raw token hash of a session (tests and diagnostics only).
pub fn token_hash(conn: &Connection, session_id: &SessionId) -> ApiResult<Option<[u8; 32]>> {
    Ok(conn
        .query_row(
            "SELECT token_hash FROM sessions WHERE session_id = ?1",
            [&session_id.as_bytes()[..]],
            |r| get_array(r, "token_hash"),
        )
        .optional()?)
}
