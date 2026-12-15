//! Queries of the `pastes` table and the paste columns of `accounts` (data-model §18.2).

use pvault_core::device::SessionId;
use pvault_core::encoding::{AccountId, DeviceId};
use pvault_core::paste::PasteId;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::{Value, json};

use crate::db::{get_array, get_id, get_opt_array, get_opt_id};
use crate::error::{ApiError, ApiResult};

/// `pastes.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasteState {
    /// Blob parts arriving; never listed.
    Uploading,
    /// Listed until it expires, is deleted or (one-time) taken.
    Complete,
    /// A one-time file between take and blob deletion (record emptied).
    Taken,
}

impl PasteState {
    /// Stored string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Uploading => "uploading",
            Self::Complete => "complete",
            Self::Taken => "taken",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "uploading" => Self::Uploading,
            "complete" => Self::Complete,
            "taken" => Self::Taken,
            _ => return None,
        })
    }
}

/// A `pastes` row without its record.
#[derive(Debug, Clone)]
pub struct PasteRow {
    /// Id.
    pub paste_id: PasteId,
    /// Owner.
    pub account_id: AccountId,
    /// Creating session's device.
    pub sender_device_id: DeviceId,
    /// Creating session (only it uploads and completes).
    pub sender_session_id: SessionId,
    /// Target device.
    pub target_device_id: Option<DeviceId>,
    /// Root epoch.
    pub paste_root_epoch: u32,
    /// Sender clock, ms.
    pub client_created_at: i64,
    /// Server time at completion.
    pub created_at: Option<i64>,
    /// `None` = never.
    pub expires_at: Option<i64>,
    /// One-time.
    pub burn: bool,
    /// Pinned.
    pub pinned: bool,
    /// Record length.
    pub record_size: u64,
    /// Blob length (`None` = no file).
    pub blob_size: Option<u64>,
    /// Blob SHA-256 once complete.
    pub blob_hash: Option<[u8; 32]>,
    /// Blob bytes received.
    pub received: u64,
    /// State.
    pub state: PasteState,
    /// The session that took a one-time file.
    pub taken_session_id: Option<SessionId>,
    /// When it was taken.
    pub taken_at: Option<i64>,
}

fn bad_row() -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Text,
        "pastes row does not parse".into(),
    )
}

const COLUMNS: &str = "paste_id, account_id, sender_device_id, sender_session_id, target_device_id,
    paste_root_epoch,
    client_created_at, created_at, expires_at, burn, pinned, length(record) AS record_size,
    blob_size, blob_hash, received, state, taken_session_id, taken_at";

fn from_row(r: &Row<'_>) -> rusqlite::Result<PasteRow> {
    let u = |v: i64| u64::try_from(v).map_err(|_| bad_row());
    Ok(PasteRow {
        paste_id: get_id(r, "paste_id")?,
        account_id: get_id(r, "account_id")?,
        sender_device_id: get_id(r, "sender_device_id")?,
        sender_session_id: SessionId::from_bytes(get_array::<16>(r, "sender_session_id")?),
        target_device_id: get_opt_id(r, "target_device_id")?,
        paste_root_epoch: u32::try_from(r.get::<_, i64>("paste_root_epoch")?)
            .map_err(|_| bad_row())?,
        client_created_at: r.get("client_created_at")?,
        created_at: r.get("created_at")?,
        expires_at: r.get("expires_at")?,
        burn: r.get::<_, i64>("burn")? != 0,
        pinned: r.get::<_, i64>("pinned")? != 0,
        record_size: u(r.get("record_size")?)?,
        blob_size: r.get::<_, Option<i64>>("blob_size")?.map(u).transpose()?,
        blob_hash: get_opt_array::<32>(r, "blob_hash")?,
        received: u(r.get("received")?)?,
        state: PasteState::parse(&r.get::<_, String>("state")?).ok_or_else(bad_row)?,
        taken_session_id: get_opt_array::<16>(r, "taken_session_id")?.map(SessionId::from_bytes),
        taken_at: r.get("taken_at")?,
    })
}

impl PasteRow {
    /// Whether a complete paste is past its `expires_at` (api.md §18.4: `expires_at ≤ now`).
    pub fn expired(&self, now: i64) -> bool {
        self.expires_at.is_some_and(|e| e <= now)
    }

    /// Complete and not expired: what list, get, take, update and download see.
    pub fn live(&self, now: i64) -> bool {
        self.state == PasteState::Complete && !self.expired(now)
    }

    /// The wire header (api.md §18.2).
    pub fn header(&self, taken: bool) -> Value {
        json!({
            "paste_id": self.paste_id,
            "sender_device_id": self.sender_device_id,
            "target_device_id": self.target_device_id,
            "paste_root_epoch": self.paste_root_epoch,
            "client_created_at": self.client_created_at,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "burn": self.burn,
            "pinned": self.pinned,
            "record_size": self.record_size,
            "blob_size": self.blob_size,
            "taken": taken,
        })
    }
}

/// One row (any account, any state); the caller checks the account.
pub fn get(c: &Connection, id: &PasteId) -> ApiResult<Option<PasteRow>> {
    Ok(c.query_row(
        &format!("SELECT {COLUMNS} FROM pastes WHERE paste_id = ?1"),
        [&id.as_bytes()[..]],
        from_row,
    )
    .optional()?)
}

/// The row if it belongs to `account`; otherwise `404 not_found` (unknown and foreign ids alike).
pub fn get_own(c: &Connection, id: &PasteId, account: &AccountId) -> ApiResult<PasteRow> {
    match get(c, id)? {
        Some(r) if r.account_id == *account => Ok(r),
        _ => Err(ApiError::not_found()),
    }
}

/// The record bytes.
pub fn record(c: &Connection, id: &PasteId) -> ApiResult<Vec<u8>> {
    Ok(c.query_row(
        "SELECT record FROM pastes WHERE paste_id = ?1",
        [&id.as_bytes()[..]],
        |r| r.get(0),
    )?)
}

/// Every live paste of the account, pinned first, then newest `created_at` first (api.md §18.4).
pub fn list_live(c: &Connection, account: &AccountId, now: i64) -> ApiResult<Vec<PasteRow>> {
    let mut st = c.prepare(&format!(
        "SELECT {COLUMNS} FROM pastes
         WHERE account_id = ?1 AND state = 'complete' AND (expires_at IS NULL OR expires_at > ?2)
         ORDER BY pinned DESC, created_at DESC, paste_id"
    ))?;
    let rows = st
        .query_map(params![&account.as_bytes()[..], now], from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// `(count, bytes)` of the account's pastes in any state (data-model §18.3: records + blobs).
pub fn usage(c: &Connection, account: &AccountId) -> ApiResult<(u64, u64)> {
    let (n, b): (i64, i64) = c.query_row(
        "SELECT COUNT(*), COALESCE(SUM(length(record) + COALESCE(blob_size, 0)), 0)
         FROM pastes WHERE account_id = ?1",
        [&account.as_bytes()[..]],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok((u64::try_from(n).unwrap_or(0), u64::try_from(b).unwrap_or(0)))
}

/// The account's paste sequence.
pub fn seq(c: &Connection, account: &AccountId) -> ApiResult<u64> {
    let v: i64 = c.query_row(
        "SELECT paste_seq FROM accounts WHERE account_id = ?1",
        [&account.as_bytes()[..]],
        |r| r.get(0),
    )?;
    Ok(u64::try_from(v).unwrap_or(0))
}

/// Bumps the account's paste sequence; returns the new value.
pub fn bump_seq(c: &Connection, account: &AccountId) -> ApiResult<u64> {
    let v: i64 = c.query_row(
        "UPDATE accounts SET paste_seq = paste_seq + 1 WHERE account_id = ?1 RETURNING paste_seq",
        [&account.as_bytes()[..]],
        |r| r.get(0),
    )?;
    Ok(u64::try_from(v).unwrap_or(0))
}

/// Deletes one row.
pub fn delete(c: &Connection, id: &PasteId) -> ApiResult<()> {
    c.execute(
        "DELETE FROM pastes WHERE paste_id = ?1",
        [&id.as_bytes()[..]],
    )?;
    Ok(())
}

/// Deletes every paste of the account; returns the ids (their files go after the commit).
pub fn delete_all(c: &Connection, account: &AccountId) -> ApiResult<Vec<[u8; 16]>> {
    let mut st = c.prepare("DELETE FROM pastes WHERE account_id = ?1 RETURNING paste_id")?;
    let ids = st
        .query_map([&account.as_bytes()[..]], |r| {
            get_array::<16>(r, "paste_id")
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ids)
}

/// The stored paste-root grant: `(user_key_epoch, paste_root_epoch, grant, sig)`.
pub type StoredRoot = (u32, u32, Vec<u8>, Vec<u8>);

/// The account's paste-root grant, if any.
pub fn root(c: &Connection, account: &AccountId) -> ApiResult<Option<StoredRoot>> {
    type Cols = (Option<i64>, Option<i64>, Option<Vec<u8>>, Option<Vec<u8>>);
    let r: Option<Cols> = c
        .query_row(
            "SELECT paste_root_user_epoch, paste_root_epoch, paste_root_grant, paste_root_sig
             FROM accounts WHERE account_id = ?1",
            [&account.as_bytes()[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    match r {
        Some((Some(u), Some(e), Some(g), Some(s))) => Ok(Some((
            u32::try_from(u).map_err(|_| ApiError::internal())?,
            u32::try_from(e).map_err(|_| ApiError::internal())?,
            g,
            s,
        ))),
        _ => Ok(None),
    }
}

/// Stores the paste-root grant.
pub fn set_root(
    c: &Connection,
    account: &AccountId,
    user_key_epoch: u32,
    paste_root_epoch: u32,
    grant: &[u8],
    sig: &[u8],
) -> ApiResult<()> {
    c.execute(
        "UPDATE accounts SET paste_root_user_epoch = ?2, paste_root_epoch = ?3,
             paste_root_grant = ?4, paste_root_sig = ?5
         WHERE account_id = ?1",
        params![
            &account.as_bytes()[..],
            i64::from(user_key_epoch),
            i64::from(paste_root_epoch),
            grant,
            sig
        ],
    )?;
    Ok(())
}

/// The account's current `user_key_epoch`.
pub fn user_key_epoch(c: &Connection, account: &AccountId) -> ApiResult<u32> {
    let v: i64 = c.query_row(
        "SELECT user_key_epoch FROM accounts WHERE account_id = ?1",
        [&account.as_bytes()[..]],
        |r| r.get(0),
    )?;
    u32::try_from(v).map_err(|_| ApiError::internal())
}
