//! Queries for this feature's table, `recoveries` (data-model §5.2, migrations 1 and 5), plus the few
//! recovery-specific statements on shared tables that no shared helper covers (ending the recovering
//! device's `recovery` sessions, the post-recovery account update, dropping WebAuthn credentials).
//! SQL only through parameters.

use pvault_core::device::{DevicePublicKey, SignAlg};
use pvault_core::encoding::{AccountId, DeviceId};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::db::sessions::EndReason;
use crate::db::{get_array, get_id, get_opt_id};
use crate::error::{ApiError, ApiResult};
use crate::http::role::Platform;

/// `recoveries.state` (api.md §4.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryState {
    /// Started, cool-down running or over but not claimed yet.
    Pending,
    /// Claimed by the recovering device (a `recovery` session exists or existed).
    Claimed,
    /// `recover/finish` succeeded.
    Finished,
    /// Cancelled from an enrolled device.
    Cancelled,
    /// The kit was regenerated or the user keys rotated (`recovery_gen` changed).
    Superseded,
    /// Not finished by `claim_until`.
    Expired,
}

impl RecoveryState {
    /// Stored / API string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Claimed => "claimed",
            Self::Finished => "finished",
            Self::Cancelled => "cancelled",
            Self::Superseded => "superseded",
            Self::Expired => "expired",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Self::Pending,
            "claimed" => Self::Claimed,
            "finished" => Self::Finished,
            "cancelled" => Self::Cancelled,
            "superseded" => Self::Superseded,
            "expired" => Self::Expired,
            _ => return None,
        })
    }

    /// `pending` or `claimed`.
    pub const fn is_open(self) -> bool {
        matches!(self, Self::Pending | Self::Claimed)
    }
}

/// How an open recovery ended without finishing (`recoveries.end_reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndKind {
    /// `recover/{id}/cancel`.
    Cancelled,
    /// `recovery_gen` changed.
    Superseded,
    /// Past `claim_until`.
    Expired,
}

impl EndKind {
    /// The state it leaves the row in.
    pub const fn state(self) -> RecoveryState {
        match self {
            Self::Cancelled => RecoveryState::Cancelled,
            Self::Superseded => RecoveryState::Superseded,
            Self::Expired => RecoveryState::Expired,
        }
    }
}

/// One `recoveries` row. Nothing in it is secret.
#[derive(Debug, Clone)]
pub struct RecoveryRow {
    /// 16 B server RNG.
    pub recovery_id: [u8; 16],
    /// Account.
    pub account_id: AccountId,
    /// State.
    pub state: RecoveryState,
    /// Started, ms.
    pub started_at: i64,
    /// `started_at + 24 h`: the claim is allowed from here (inclusive).
    pub not_before: i64,
    /// `not_before + 72 h`: the last ms at which a claim or finish is allowed (inclusive).
    pub claim_until: i64,
    /// The account's `recovery_gen` at start.
    pub recovery_gen: i64,
    /// The recovering device.
    pub device_id: DeviceId,
    /// Its name as declared at start.
    pub device_name: String,
    /// Its platform (native only).
    pub platform: Platform,
    /// Its `sign_alg`.
    pub sign_alg: SignAlg,
    /// Its `DeviceSignKP` public key.
    pub sign_pk: Vec<u8>,
    /// `node_stable_id` of the start.
    pub started_node: String,
    /// `node_name` of the start.
    pub started_node_name: String,
    /// First claim, ms.
    pub claimed_at: Option<i64>,
    /// Finished, ms.
    pub finished_at: Option<i64>,
    /// Cancelled / superseded / expired, ms.
    pub ended_at: Option<i64>,
    /// The device that cancelled it.
    pub ended_by_device: Option<DeviceId>,
    /// 1-h reminder sent, ms.
    pub reminder_sent_at: Option<i64>,
    /// The row-71 attestation challenge `start` took (D92 Q-A): the device key's Android chain
    /// carries it, since the key is fixed here and the `recover` challenge comes only with a claim.
    pub attest_challenge: Option<[u8; 32]>,
}

impl RecoveryRow {
    /// The recovering device's key, parsed by the core.
    pub fn public_key(&self) -> ApiResult<DevicePublicKey> {
        DevicePublicKey::from_bytes(self.sign_alg, &self.sign_pk).map_err(|_| {
            tracing::error!("stored recovery device key does not parse");
            ApiError::internal()
        })
    }

    /// When the row stopped being open (finish or end), if it did.
    pub fn closed_at(&self) -> Option<i64> {
        self.ended_at.or(self.finished_at)
    }
}

const COLS: &str = "recovery_id, account_id, state, started_at, not_before, claim_until, \
     recovery_gen, device_id, device_name, platform, sign_alg, sign_pk, started_node, \
     started_node_name, claimed_at, finished_at, ended_at, ended_by_device, reminder_sent_at, \
     attest_challenge";

fn bad(col: &'static str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, col.into())
}

fn from_row(r: &Row<'_>) -> rusqlite::Result<RecoveryRow> {
    let state: String = r.get("state")?;
    let platform: String = r.get("platform")?;
    let sign_alg: i64 = r.get("sign_alg")?;
    Ok(RecoveryRow {
        recovery_id: get_array(r, "recovery_id")?,
        account_id: get_id(r, "account_id")?,
        state: RecoveryState::parse(&state).ok_or_else(|| bad("recoveries.state"))?,
        started_at: r.get("started_at")?,
        not_before: r.get("not_before")?,
        claim_until: r.get("claim_until")?,
        recovery_gen: r.get("recovery_gen")?,
        device_id: get_id(r, "device_id")?,
        device_name: r.get("device_name")?,
        platform: Platform::parse(&platform).ok_or_else(|| bad("recoveries.platform"))?,
        sign_alg: u8::try_from(sign_alg)
            .ok()
            .and_then(|c| SignAlg::from_code(c).ok())
            .ok_or_else(|| bad("recoveries.sign_alg"))?,
        sign_pk: r.get("sign_pk")?,
        started_node: r.get("started_node")?,
        started_node_name: r.get("started_node_name")?,
        claimed_at: r.get("claimed_at")?,
        finished_at: r.get("finished_at")?,
        ended_at: r.get("ended_at")?,
        ended_by_device: get_opt_id(r, "ended_by_device")?,
        reminder_sent_at: r.get("reminder_sent_at")?,
        attest_challenge: r
            .get::<_, Option<Vec<u8>>>("attest_challenge")?
            .map(|v| {
                <[u8; 32]>::try_from(v.as_slice()).map_err(|_| bad("recoveries.attest_challenge"))
            })
            .transpose()?,
    })
}

/// Inserts a new `pending` row.
pub fn insert(conn: &Connection, r: &RecoveryRow) -> ApiResult<()> {
    conn.execute(
        &format!(
            "INSERT INTO recoveries ({COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, \
             ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)"
        ),
        params![
            &r.recovery_id[..],
            &r.account_id.as_bytes()[..],
            r.state.as_str(),
            r.started_at,
            r.not_before,
            r.claim_until,
            r.recovery_gen,
            &r.device_id.as_bytes()[..],
            r.device_name,
            r.platform.as_str(),
            r.sign_alg.code(),
            r.sign_pk,
            r.started_node,
            r.started_node_name,
            r.claimed_at,
            r.finished_at,
            r.ended_at,
            r.ended_by_device.as_ref().map(|d| &d.as_bytes()[..]),
            r.reminder_sent_at,
            r.attest_challenge.as_ref().map(|c| &c[..]),
        ],
    )?;
    Ok(())
}

/// The row with this id **in this account** (`None` for another account's id: no cross-account reads).
pub fn get(
    conn: &Connection,
    account_id: &AccountId,
    recovery_id: &[u8; 16],
) -> ApiResult<Option<RecoveryRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLS} FROM recoveries WHERE recovery_id = ?1 AND account_id = ?2"),
            params![&recovery_id[..], &account_id.as_bytes()[..]],
            from_row,
        )
        .optional()?)
}

/// The account's open (`pending`/`claimed`) row, if any (at most one: partial unique index).
pub fn open_for_account(
    conn: &Connection,
    account_id: &AccountId,
) -> ApiResult<Option<RecoveryRow>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {COLS} FROM recoveries
                 WHERE account_id = ?1 AND state IN ('pending', 'claimed')"
            ),
            [&account_id.as_bytes()[..]],
            from_row,
        )
        .optional()?)
}

/// Every open row (the job; there is one account, so this is at most a handful).
pub fn all_open(conn: &Connection) -> ApiResult<Vec<RecoveryRow>> {
    let mut st = conn.prepare(&format!(
        "SELECT {COLS} FROM recoveries WHERE state IN ('pending', 'claimed') ORDER BY started_at"
    ))?;
    let rows = st.query_map([], from_row)?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// `pending` → `claimed` (or a repeated claim of a `claimed` row): `claimed_at` keeps the first claim.
pub fn set_claimed(conn: &Connection, recovery_id: &[u8; 16], now: i64) -> ApiResult<()> {
    conn.execute(
        "UPDATE recoveries SET state = 'claimed', claimed_at = COALESCE(claimed_at, ?2)
         WHERE recovery_id = ?1 AND state IN ('pending', 'claimed')",
        params![&recovery_id[..], now],
    )?;
    Ok(())
}

/// `claimed` → `finished`. Errors if the row wasn't `claimed` (the caller checked it in the same
/// transaction, so that is a bug).
pub fn set_finished(conn: &Connection, recovery_id: &[u8; 16], now: i64) -> ApiResult<()> {
    let n = conn.execute(
        "UPDATE recoveries SET state = 'finished', finished_at = ?2
         WHERE recovery_id = ?1 AND state = 'claimed'",
        params![&recovery_id[..], now],
    )?;
    if n == 1 {
        Ok(())
    } else {
        tracing::error!("recovery row not claimed at finish");
        Err(ApiError::internal())
    }
}

/// Open → cancelled / superseded / expired. Returns whether this call ended it.
pub fn set_ended(
    conn: &Connection,
    recovery_id: &[u8; 16],
    kind: EndKind,
    by: Option<&DeviceId>,
    now: i64,
) -> ApiResult<bool> {
    let s = kind.state().as_str();
    Ok(conn.execute(
        "UPDATE recoveries SET state = ?2, end_reason = ?2, ended_at = ?3, ended_by_device = ?4
         WHERE recovery_id = ?1 AND state IN ('pending', 'claimed')",
        params![&recovery_id[..], s, now, by.map(|d| &d.as_bytes()[..])],
    )? == 1)
}

/// Records the 1-h reminder.
pub fn set_reminded(conn: &Connection, recovery_id: &[u8; 16], now: i64) -> ApiResult<()> {
    conn.execute(
        "UPDATE recoveries SET reminder_sent_at = ?2 WHERE recovery_id = ?1",
        params![&recovery_id[..], now],
    )?;
    Ok(())
}

/// Deletes ended/finished rows closed before `cutoff` (data-model §5.2: kept 2 years).
pub fn purge_closed_before(conn: &Connection, cutoff: i64) -> ApiResult<usize> {
    Ok(conn.execute(
        "DELETE FROM recoveries WHERE state NOT IN ('pending', 'claimed')
         AND COALESCE(ended_at, finished_at, started_at) < ?1",
        [cutoff],
    )?)
}

// --- shared tables, recovery-specific statements --------------------------------------------------

/// Ends the open `recovery` sessions of the recovering device (claim repeat, cancel, supersede,
/// expiry). `sessions` has no shared helper for "by kind"; a recovery session's device is not a
/// `devices` row, so `end_for_device` would also be too wide only in theory, but this keeps it exact.
pub fn end_recovery_sessions(
    conn: &Connection,
    account_id: &AccountId,
    device_id: &DeviceId,
    now: i64,
    reason: EndReason,
) -> ApiResult<usize> {
    Ok(conn.execute(
        "UPDATE sessions SET ended_at = ?3, end_reason = ?4
         WHERE account_id = ?1 AND device_id = ?2 AND kind = 'recovery' AND ended_at IS NULL",
        params![
            &account_id.as_bytes()[..],
            &device_id.as_bytes()[..],
            now,
            reason.as_str()
        ],
    )?)
}

/// Whether a `devices` row with this id exists (in any account: the id is the table's key).
pub fn device_id_in_use(conn: &Connection, device_id: &DeviceId) -> ApiResult<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM devices WHERE device_id = ?1",
            [&device_id.as_bytes()[..]],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// The new secrets and blobs `recover/finish` stores (api.md §4.12). Hashes are PHC strings.
pub struct AccountReset<'a> {
    /// New canonical `KdfParams`.
    pub kdf_params: &'a [u8; 29],
    /// New `AuthHash`.
    pub auth_hash: &'a str,
    /// New `RecoveryAuthHash`.
    pub recovery_auth_hash: &'a str,
    /// `recovery_gen + 1`.
    pub recovery_gen: i64,
    /// New `bundle_kek`.
    pub bundle_kek: &'a [u8; 105],
    /// New `bundle_recovery`.
    pub bundle_recovery: &'a [u8; 105],
}

/// Writes the post-recovery account: new KDF params, hashes, bundles, `recovery_gen`, state
/// `needs_security_keys`, `mp_changed_at` = `kit_generated_at` = now.
pub fn reset_account(
    conn: &Connection,
    account_id: &AccountId,
    r: &AccountReset<'_>,
    now: i64,
) -> ApiResult<()> {
    let n = conn.execute(
        "UPDATE accounts SET kdf_params = ?2, auth_hash = ?3, recovery_auth_hash = ?4,
             recovery_gen = ?5, bundle_kek = ?6, bundle_recovery = ?7,
             state = 'needs_security_keys', mp_changed_at = ?8, kit_generated_at = ?8
         WHERE account_id = ?1",
        params![
            &account_id.as_bytes()[..],
            &r.kdf_params[..],
            r.auth_hash,
            r.recovery_auth_hash,
            r.recovery_gen,
            &r.bundle_kek[..],
            &r.bundle_recovery[..],
            now
        ],
    )?;
    if n == 1 {
        Ok(())
    } else {
        Err(ApiError::internal())
    }
}

/// Deletes every WebAuthn credential of the account (D18: a recovery removes every YubiKey).
pub fn delete_webauthn_credentials(conn: &Connection, account_id: &AccountId) -> ApiResult<usize> {
    Ok(conn.execute(
        "DELETE FROM webauthn_credentials WHERE account_id = ?1",
        [&account_id.as_bytes()[..]],
    )?)
}

/// Every `user_key_epoch → user_ed25519_pk` of the account (`account_epoch_keys`).
pub fn epoch_keys(conn: &Connection, account_id: &AccountId) -> ApiResult<Vec<(u32, [u8; 32])>> {
    let mut st = conn.prepare(
        "SELECT user_key_epoch, user_ed25519_pk FROM account_epoch_keys WHERE account_id = ?1",
    )?;
    let rows = st
        .query_map([&account_id.as_bytes()[..]], |r| {
            let e: i64 = r.get(0)?;
            Ok((e, get_array::<32>(r, "user_ed25519_pk")?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(e, k)| {
            u32::try_from(e)
                .map(|e| (e, k))
                .map_err(|_| ApiError::internal())
        })
        .collect()
}
