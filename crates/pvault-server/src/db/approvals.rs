//! `approvals` (data-model §20.3, crypto §26.4, api.md §19.3).

use pvault_core::encoding::{AccountId, DeviceId, encode_b64url};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::{Value, json};

use crate::db::get_id;
use crate::error::ApiResult;

/// TTL of an approval and of the challenge it reserves (crypto §26.4: 10 min).
pub const TTL_MS: i64 = 10 * 60 * 1000;
/// Rows older than this are deleted (data-model §20.3: 24 h; the audit log keeps the history).
pub const KEEP_MS: i64 = 24 * 3600 * 1000;
/// Wrong codes that end an approval (crypto §26.4).
pub const MAX_WRONG_CODES: i64 = 3;

/// `approvals.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A new device's enrolment.
    Enrol,
    /// A web viewer sign-in.
    WebLogin,
}

impl Kind {
    /// The stored word.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enrol => "enrol",
            Self::WebLogin => "web_login",
        }
    }
}

/// One row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRow {
    /// Id.
    pub approval_id: [u8; 16],
    /// Account.
    pub account_id: AccountId,
    /// `enrol` / `web_login`.
    pub kind: String,
    /// The requesting device.
    pub device_id: DeviceId,
    /// Its `sign_alg`.
    pub sign_alg: u8,
    /// Its `sign_pk`.
    pub sign_pk: Vec<u8>,
    /// Its name.
    pub device_name: String,
    /// Its platform.
    pub platform: String,
    /// The challenge it is bound to.
    pub challenge: [u8; 32],
    /// `SHA-256(approval_id ‖ code)`.
    pub code_hash: [u8; 32],
    /// Wrong codes so far.
    pub wrong_codes: i64,
    /// `waiting` / `approved` / `denied` / `expired` / `used`.
    pub state: String,
    /// Created, ms.
    pub created_at: i64,
    /// Expires, ms.
    pub expires_at: i64,
    /// The requesting peer key.
    pub created_peer: String,
    /// The requesting peer's display (address, node name).
    pub created_peer_name: String,
    /// Who decided.
    pub decided_by_device: Option<Vec<u8>>,
    /// When.
    pub decided_at: Option<i64>,
}

const COLS: &str = "approval_id, account_id, kind, device_id, sign_alg, sign_pk, device_name, platform, \
     challenge, code_hash, wrong_codes, state, created_at, expires_at, created_peer, created_peer_name, \
     decided_by_device, decided_at";

fn fix<const N: usize>(v: Vec<u8>, i: usize) -> rusqlite::Result<[u8; N]> {
    v.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            i,
            rusqlite::types::Type::Blob,
            "approvals".into(),
        )
    })
}

fn from_row(r: &Row<'_>) -> rusqlite::Result<ApprovalRow> {
    let arr = |c: &str| -> rusqlite::Result<Vec<u8>> { r.get(c) };

    Ok(ApprovalRow {
        approval_id: fix::<16>(arr("approval_id")?, 0)?,
        account_id: get_id(r, "account_id")?,
        kind: r.get("kind")?,
        device_id: get_id(r, "device_id")?,
        sign_alg: r.get("sign_alg")?,
        sign_pk: r.get("sign_pk")?,
        device_name: r.get("device_name")?,
        platform: r.get("platform")?,
        challenge: fix::<32>(arr("challenge")?, 8)?,
        code_hash: fix::<32>(arr("code_hash")?, 9)?,
        wrong_codes: r.get("wrong_codes")?,
        state: r.get("state")?,
        created_at: r.get("created_at")?,
        expires_at: r.get("expires_at")?,
        created_peer: r.get("created_peer")?,
        created_peer_name: r.get("created_peer_name")?,
        decided_by_device: r.get("decided_by_device")?,
        decided_at: r.get("decided_at")?,
    })
}

/// Inserts a new approval.
pub fn insert(conn: &Connection, a: &ApprovalRow) -> ApiResult<()> {
    conn.execute(
        &format!("INSERT INTO approvals ({COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)"),
        params![
            &a.approval_id[..],
            &a.account_id.as_bytes()[..],
            a.kind,
            &a.device_id.as_bytes()[..],
            a.sign_alg,
            a.sign_pk,
            a.device_name,
            a.platform,
            &a.challenge[..],
            &a.code_hash[..],
            a.wrong_codes,
            a.state,
            a.created_at,
            a.expires_at,
            a.created_peer,
            a.created_peer_name,
            a.decided_by_device,
            a.decided_at,
        ],
    )?;
    Ok(())
}

/// One approval by id (any account).
pub fn get(conn: &Connection, id: &[u8; 16]) -> ApiResult<Option<ApprovalRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLS} FROM approvals WHERE approval_id = ?1"),
            [&id[..]],
            from_row,
        )
        .optional()?)
}

/// The account's waiting, unexpired approvals.
pub fn waiting(conn: &Connection, account: &AccountId, now: i64) -> ApiResult<Vec<ApprovalRow>> {
    let mut st = conn.prepare(&format!(
        "SELECT {COLS} FROM approvals WHERE account_id = ?1 AND state = 'waiting' AND expires_at > ?2 ORDER BY created_at"
    ))?;
    let v = st
        .query_map(params![&account.as_bytes()[..], now], from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(v)
}

/// Approvals created for `(account, peer)` since `since` (the 5 / 15 min limit).
pub fn count_for_peer_since(
    conn: &Connection,
    account: &AccountId,
    peer: &str,
    since: i64,
) -> ApiResult<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM approvals WHERE account_id = ?1 AND created_peer = ?2 AND created_at >= ?3",
        params![&account.as_bytes()[..], peer, since],
        |r| r.get(0),
    )?)
}

/// Sets the state (with the deciding device, if any).
pub fn set_state(
    conn: &Connection,
    id: &[u8; 16],
    from: &str,
    to: &str,
    by: Option<&DeviceId>,
    now: i64,
) -> ApiResult<bool> {
    Ok(conn.execute(
        "UPDATE approvals SET state = ?3, decided_by_device = COALESCE(?4, decided_by_device),
             decided_at = CASE WHEN ?4 IS NULL THEN decided_at ELSE ?5 END
         WHERE approval_id = ?1 AND state = ?2",
        params![&id[..], from, to, by.map(|d| d.as_bytes().to_vec()), now],
    )? == 1)
}

/// One more wrong code; returns the new count.
pub fn bump_wrong(conn: &Connection, id: &[u8; 16]) -> ApiResult<i64> {
    conn.execute(
        "UPDATE approvals SET wrong_codes = wrong_codes + 1 WHERE approval_id = ?1",
        [&id[..]],
    )?;
    Ok(conn.query_row(
        "SELECT wrong_codes FROM approvals WHERE approval_id = ?1",
        [&id[..]],
        |r| r.get(0),
    )?)
}

/// Ends every `waiting` or `approved` approval of `account` as `expired` (a `key_add` applied: the
/// account is keyed, IP-9 review M3); returns how many.
pub fn void_open(conn: &Connection, account: &AccountId, now: i64) -> ApiResult<usize> {
    Ok(conn.execute(
        "UPDATE approvals SET state = 'expired', decided_at = COALESCE(decided_at, ?2)
         WHERE account_id = ?1 AND state IN ('waiting', 'approved')",
        params![&account.as_bytes()[..], now],
    )?)
}

/// Expires waiting approvals past their TTL and deletes rows older than [`KEEP_MS`].
pub fn housekeeping(conn: &Connection, now: i64) -> ApiResult<()> {
    conn.execute("UPDATE approvals SET state = 'expired' WHERE state IN ('waiting', 'approved') AND expires_at <= ?1", [now])?;
    conn.execute(
        "DELETE FROM approvals WHERE created_at < ?1",
        [now - KEEP_MS],
    )?;
    Ok(())
}

/// The wire object of api.md §19.3 (never the code).
pub fn to_json(a: &ApprovalRow, fingerprint: &str, now: i64) -> Value {
    let state = if a.state == "waiting" && now >= a.expires_at {
        "expired"
    } else {
        a.state.as_str()
    };
    json!({
        "approval_id": encode_b64url(&a.approval_id),
        "kind": a.kind,
        "device": { "name": a.device_name, "platform": a.platform, "fingerprint": fingerprint },
        "peer": a.created_peer_name,
        "created_at": a.created_at,
        "expires_at": a.expires_at,
        "state": state,
    })
}
