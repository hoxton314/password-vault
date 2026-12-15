//! `delayed_actions` (data-model §20.2, crypto §26.3, api.md §19.2).

use pvault_core::device::SessionId;
use pvault_core::encoding::{AccountId, DeviceId, encode_b64url};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::{Value, json};

use crate::db::get_id;

fn get_id_opt(r: &Row<'_>, col: &str) -> rusqlite::Result<Option<DeviceId>> {
    let v: Option<Vec<u8>> = r.get(col)?;
    Ok(v.and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
        .map(DeviceId::from_bytes))
}
use crate::error::{ApiError, ApiResult};

/// `delayed_actions.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// MP / `KdfParams` change (claim).
    MpChange,
    /// Kit regeneration (claim).
    KitRegen,
    /// User / vault key rotation (claim).
    RotateKeys,
    /// Restore manifest (claim).
    Restore,
    /// Manual re-anchor (claim).
    Reanchor,
    /// Revoking another device (auto).
    Revoke,
    /// Adding a security key (auto).
    KeyAdd,
    /// Device-key change (auto).
    DeviceKey,
    /// Registering / replacing an approval key (auto).
    ApprovalKey,
    /// Lowering the delay (auto).
    DelayLower,
    /// Raising the MP age (auto) or loosening the signed record (claim).
    Policy,
}

impl Kind {
    /// The stored word.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MpChange => "mp_change",
            Self::KitRegen => "kit_regen",
            Self::RotateKeys => "rotate_keys",
            Self::Restore => "restore",
            Self::Reanchor => "reanchor",
            Self::Revoke => "revoke",
            Self::KeyAdd => "key_add",
            Self::DeviceKey => "device_key",
            Self::ApprovalKey => "approval_key",
            Self::DelayLower => "delay_lower",
            Self::Policy => "policy",
        }
    }

    /// Parses a stored word.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "mp_change" => Self::MpChange,
            "kit_regen" => Self::KitRegen,
            "rotate_keys" => Self::RotateKeys,
            "restore" => Self::Restore,
            "reanchor" => Self::Reanchor,
            "revoke" => Self::Revoke,
            "key_add" => Self::KeyAdd,
            "device_key" => Self::DeviceKey,
            "approval_key" => Self::ApprovalKey,
            "delay_lower" => Self::DelayLower,
            "policy" => Self::Policy,
            _ => return None,
        })
    }
}

/// `delayed_actions.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Waiting for `not_before`.
    Pending,
    /// A claim kind past `not_before`, claimable until `claim_until`.
    Ready,
    /// An auto kind applied by the job.
    Applied,
    /// A claim kind finished by its initiator.
    Finished,
    /// Cancelled.
    Cancelled,
    /// Superseded (by a recovery, a senior start, an MP change, a revoke of its initiator, …).
    Superseded,
    /// A claim kind not claimed by `claim_until`.
    Expired,
}

impl State {
    /// The stored word.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Applied => "applied",
            Self::Finished => "finished",
            Self::Cancelled => "cancelled",
            Self::Superseded => "superseded",
            Self::Expired => "expired",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Self::Pending,
            "ready" => Self::Ready,
            "applied" => Self::Applied,
            "finished" => Self::Finished,
            "cancelled" => Self::Cancelled,
            "superseded" => Self::Superseded,
            "expired" => Self::Expired,
            _ => return None,
        })
    }

    /// `pending` or `ready`.
    pub const fn is_open(self) -> bool {
        matches!(self, Self::Pending | Self::Ready)
    }
}

/// One row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionRow {
    /// Id.
    pub action_id: [u8; 16],
    /// Account.
    pub account_id: AccountId,
    /// Kind.
    pub kind: Kind,
    /// Target (device id / credential id / vault id), as the device-op target bytes.
    pub target: Option<Vec<u8>>,
    /// CBOR-free JSON of the parameters fixed at start (no secrets).
    pub params: Option<Value>,
    /// State.
    pub state: State,
    /// Started, ms.
    pub started_at: i64,
    /// Effect no earlier than, ms.
    pub not_before: i64,
    /// Claim kinds: last claim time, ms.
    pub claim_until: Option<i64>,
    /// Initiating device.
    pub started_by_device: DeviceId,
    /// Initiating session.
    pub started_by_session: SessionId,
    /// Initiating peer.
    pub started_peer: String,
    /// Reminder pushed, ms.
    pub reminder_sent_at: Option<i64>,
    /// Ended, ms.
    pub ended_at: Option<i64>,
    /// Ending device (cancel).
    pub ended_by_device: Option<DeviceId>,
    /// Why it ended.
    pub end_reason: Option<String>,
}

const COLS: &str = "action_id, account_id, kind, target, params, state, started_at, not_before, \
     claim_until, started_by_device, started_by_session, started_peer, reminder_sent_at, ended_at, \
     ended_by_device, end_reason";

fn from_row(r: &Row<'_>) -> rusqlite::Result<ActionRow> {
    let bad = |c| {
        rusqlite::Error::FromSqlConversionFailure(
            c,
            rusqlite::types::Type::Text,
            "delayed_actions".into(),
        )
    };
    let kind: String = r.get("kind")?;
    let state: String = r.get("state")?;
    let params: Option<Vec<u8>> = r.get("params")?;
    Ok(ActionRow {
        action_id: r
            .get::<_, Vec<u8>>("action_id")?
            .try_into()
            .map_err(|_| bad(0))?,
        account_id: get_id(r, "account_id")?,
        kind: Kind::parse(&kind).ok_or_else(|| bad(2))?,
        target: r.get("target")?,
        params: params.and_then(|p| serde_json::from_slice(&p).ok()),
        state: State::parse(&state).ok_or_else(|| bad(5))?,
        started_at: r.get("started_at")?,
        not_before: r.get("not_before")?,
        claim_until: r.get("claim_until")?,
        started_by_device: get_id(r, "started_by_device")?,
        started_by_session: get_id(r, "started_by_session")?,
        started_peer: r.get("started_peer")?,
        reminder_sent_at: r.get("reminder_sent_at")?,
        ended_at: r.get("ended_at")?,
        ended_by_device: get_id_opt(r, "ended_by_device")?,
        end_reason: r.get("end_reason")?,
    })
}

/// Inserts a new action.
pub fn insert(conn: &Connection, a: &ActionRow) -> ApiResult<()> {
    let params = a
        .params
        .as_ref()
        .map(serde_json::to_vec)
        .transpose()
        .map_err(|_| ApiError::internal())?;
    conn.execute(
        &format!("INSERT INTO delayed_actions ({COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)"),
        params![
            &a.action_id[..],
            &a.account_id.as_bytes()[..],
            a.kind.as_str(),
            a.target,
            params,
            a.state.as_str(),
            a.started_at,
            a.not_before,
            a.claim_until,
            &a.started_by_device.as_bytes()[..],
            &a.started_by_session.as_bytes()[..],
            a.started_peer,
            a.reminder_sent_at,
            a.ended_at,
            a.ended_by_device.map(|d| d.as_bytes().to_vec()),
            a.end_reason,
        ],
    )?;
    Ok(())
}

/// One action of an account.
pub fn get(conn: &Connection, account: &AccountId, id: &[u8; 16]) -> ApiResult<Option<ActionRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLS} FROM delayed_actions WHERE account_id = ?1 AND action_id = ?2"),
            params![&account.as_bytes()[..], &id[..]],
            from_row,
        )
        .optional()?)
}

/// The account's actions, newest first (`open_only` = pending/ready); at most 200.
pub fn list(conn: &Connection, account: &AccountId, open_only: bool) -> ApiResult<Vec<ActionRow>> {
    let sql = if open_only {
        format!(
            "SELECT {COLS} FROM delayed_actions WHERE account_id = ?1 AND state IN ('pending', 'ready') ORDER BY started_at DESC LIMIT 200"
        )
    } else {
        format!(
            "SELECT {COLS} FROM delayed_actions WHERE account_id = ?1 ORDER BY started_at DESC LIMIT 200"
        )
    };
    let mut st = conn.prepare(&sql)?;
    let v = st
        .query_map([&account.as_bytes()[..]], from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(v)
}

/// The open action of `(account, kind, target)`, if any.
pub fn open_for(
    conn: &Connection,
    account: &AccountId,
    kind: Kind,
    target: Option<&[u8]>,
) -> ApiResult<Option<ActionRow>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {COLS} FROM delayed_actions WHERE account_id = ?1 AND kind = ?2
                 AND COALESCE(target, x'') = COALESCE(?3, x'') AND state IN ('pending', 'ready')"
            ),
            params![&account.as_bytes()[..], kind.as_str(), target],
            from_row,
        )
        .optional()?)
}

/// Open actions started by `device`.
pub fn open_count_by_device(conn: &Connection, device: &DeviceId) -> ApiResult<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM delayed_actions WHERE started_by_device = ?1 AND state IN ('pending', 'ready')",
        [&device.as_bytes()[..]],
        |r| r.get(0),
    )?)
}

/// Actions started by `device` in `[since, now]` (the 20 / 24 h start limit, api.md §19.2).
pub fn starts_by_device_since(conn: &Connection, device: &DeviceId, since: i64) -> ApiResult<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM delayed_actions WHERE started_by_device = ?1 AND started_at >= ?2",
        params![&device.as_bytes()[..], since],
        |r| r.get(0),
    )?)
}

/// Ends an open action (cancel / supersede / expire / finish / apply).
pub fn end(
    conn: &Connection,
    id: &[u8; 16],
    state: State,
    now: i64,
    by: Option<&DeviceId>,
    reason: &str,
) -> ApiResult<bool> {
    Ok(conn.execute(
        "UPDATE delayed_actions SET state = ?2, ended_at = ?3, ended_by_device = ?4, end_reason = ?5
         WHERE action_id = ?1 AND state IN ('pending', 'ready')",
        params![&id[..], state.as_str(), now, by.map(|d| d.as_bytes().to_vec()), reason],
    )? == 1)
}

/// `pending` → `ready` for a claim kind past `not_before`.
pub fn mark_ready(conn: &Connection, id: &[u8; 16]) -> ApiResult<()> {
    conn.execute(
        "UPDATE delayed_actions SET state = 'ready' WHERE action_id = ?1 AND state = 'pending'",
        [&id[..]],
    )?;
    Ok(())
}

/// Records the reminder.
pub fn mark_reminded(conn: &Connection, id: &[u8; 16], now: i64) -> ApiResult<()> {
    conn.execute(
        "UPDATE delayed_actions SET reminder_sent_at = ?2 WHERE action_id = ?1",
        params![&id[..], now],
    )?;
    Ok(())
}

/// Every open action of every account (the job), oldest first.
pub fn all_open(conn: &Connection) -> ApiResult<Vec<ActionRow>> {
    let mut st = conn.prepare(&format!(
        "SELECT {COLS} FROM delayed_actions WHERE state IN ('pending', 'ready') ORDER BY not_before"
    ))?;
    let v = st.query_map([], from_row)?.collect::<Result<Vec<_>, _>>()?;
    Ok(v)
}

/// Every open action of one account, without [`list`]'s 200 cap (lazy settling, the supersede and
/// key-add cancel-all paths: an internal caller must see all of them; IP-9 review L7). Newest first.
pub fn open_of_account(conn: &Connection, account: &AccountId) -> ApiResult<Vec<ActionRow>> {
    let mut st = conn.prepare(&format!(
        "SELECT {COLS} FROM delayed_actions WHERE account_id = ?1 AND state IN ('pending', 'ready') ORDER BY started_at DESC"
    ))?;
    let v = st
        .query_map([&account.as_bytes()[..]], from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(v)
}

/// Deletes closed actions older than `before` (2 years, as recoveries).
pub fn purge_closed(conn: &Connection, before: i64) -> ApiResult<usize> {
    Ok(conn.execute(
        "DELETE FROM delayed_actions WHERE state NOT IN ('pending', 'ready') AND ended_at < ?1",
        [before],
    )?)
}

/// The wire object of api.md §19.2 (`started_by` and `summary` filled by the caller).
pub fn to_json(a: &ActionRow, started_by: Value, claim_kind: bool) -> Value {
    json!({
        "action_id": encode_b64url(&a.action_id),
        "kind": a.kind.as_str(),
        "target": a.target.as_deref().map(encode_b64url),
        "state": a.state.as_str(),
        "started_at": a.started_at,
        "not_before": a.not_before,
        "claim_until": if claim_kind { a.claim_until } else { None },
        "started_by": started_by,
        "summary": a.params.clone().unwrap_or_else(|| json!({})),
        "ended_at": a.ended_at,
        "ended_by_device": a.ended_by_device.map(|d| d.to_b64url()),
        // Why it ended (api.md §19.2, D89): `key_added`, `frozen`, `superseded`, `expired`, …
        "end_reason": a.end_reason,
    })
}
