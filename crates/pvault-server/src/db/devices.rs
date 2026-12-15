//! `devices` (data-model §5.2).

use pvault_core::device::{DevicePublicKey, SignAlg};
use pvault_core::encoding::{AccountId, DeviceId};
use rusqlite::{Connection, OptionalExtension, Row, params};

use super::{get_id, get_opt_array, get_opt_id};
use crate::error::{ApiError, ApiResult};
use crate::http::role::Platform;

/// How often `last_seen_at` / `last_seen_node` are updated at most (data-model §5.2: once a minute).
pub const LAST_SEEN_RESOLUTION_MS: i64 = 60_000;

/// `devices.quick_unlock` for a new device (api.md §4.6, data-model §5.2: ios, android, linux with
/// a TPM; never web or extension). No request declares the capability, so it is inferred: crypto
/// §8.1 gives a TPM Linux device an ECDSA P-256 `DeviceSignKP` and a TPM-less one Ed25519. Used by
/// sign-up, enrolment and recovery alike.
pub fn quick_unlock_for(platform: Platform, alg: SignAlg) -> bool {
    match platform {
        Platform::Ios | Platform::Android => true,
        // Linux and Windows: only with a TPM (P-256) device key, crypto §8.3.
        Platform::Linux | Platform::Windows => alg == SignAlg::P256,
        _ => false,
    }
}

/// `devices.revoke_reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeReason {
    /// Revoked by the user from another device.
    User,
    /// Revoked by a finished recovery.
    Recovery,
    /// Signed itself out.
    SelfRevoke,
}

impl RevokeReason {
    /// Stored / API string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Recovery => "recovery",
            Self::SelfRevoke => "self",
        }
    }

    /// Parses the stored string.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "user" => Some(Self::User),
            "recovery" => Some(Self::Recovery),
            "self" => Some(Self::SelfRevoke),
            _ => None,
        }
    }
}

/// One `devices` row.
#[derive(Debug, Clone)]
pub struct DeviceRow {
    /// `device_id`.
    pub device_id: DeviceId,
    /// Owning account.
    pub account_id: AccountId,
    /// User-visible name.
    pub name: String,
    /// Platform (decides the client role).
    pub platform: Platform,
    /// `sign_alg` (crypto §8.1).
    pub sign_alg: SignAlg,
    /// `DeviceSignKP` public key (32 B Ed25519 / 65 B P-256).
    pub sign_pk: Vec<u8>,
    /// Has a quick-unlock path.
    pub quick_unlock: bool,
    /// Enrolled, ms.
    pub enrolled_at: i64,
    /// YubiKey used at enrolment.
    pub enrolled_with_credential: Option<Vec<u8>>,
    /// `node_stable_id` at enrolment.
    pub enrolled_node: String,
    /// Last seen, ms.
    pub last_seen_at: Option<i64>,
    /// Last seen node.
    pub last_seen_node: Option<String>,
    /// Last `AuthKey` proof, ms; NULL after an MP change elsewhere.
    pub last_mp_login_at: Option<i64>,
    /// `boot_marker` from the last MP login.
    pub boot_marker: Option<[u8; 16]>,
    /// Revoked at, ms.
    pub revoked_at: Option<i64>,
    /// Revoked by (device id).
    pub revoked_by: Option<DeviceId>,
    /// Why.
    pub revoke_reason: Option<RevokeReason>,
    /// WebAuthn origin of the enrolment ceremony.
    pub enrolled_origin: String,
}

impl DeviceRow {
    /// The stored `DeviceSignKP` public key, parsed by the core.
    pub fn public_key(&self) -> ApiResult<DevicePublicKey> {
        DevicePublicKey::from_bytes(self.sign_alg, &self.sign_pk).map_err(|_| {
            tracing::error!("stored device key does not parse");
            ApiError::internal()
        })
    }

    /// Whether the device is revoked.
    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }
}

const COLS: &str = "device_id, account_id, name, platform, sign_alg, sign_pk, quick_unlock, \
     enrolled_at, enrolled_with_credential, enrolled_node, last_seen_at, last_seen_node, \
     last_mp_login_at, boot_marker, revoked_at, revoked_by, revoke_reason, enrolled_origin";

fn bad(col: &'static str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, col.into())
}

fn from_row(r: &Row<'_>) -> rusqlite::Result<DeviceRow> {
    let platform: String = r.get("platform")?;
    let sign_alg: i64 = r.get("sign_alg")?;
    let reason: Option<String> = r.get("revoke_reason")?;
    Ok(DeviceRow {
        device_id: get_id(r, "device_id")?,
        account_id: get_id(r, "account_id")?,
        name: r.get("name")?,
        platform: Platform::parse(&platform).ok_or_else(|| bad("devices.platform"))?,
        sign_alg: u8::try_from(sign_alg)
            .ok()
            .and_then(|c| SignAlg::from_code(c).ok())
            .ok_or_else(|| bad("devices.sign_alg"))?,
        sign_pk: r.get("sign_pk")?,
        quick_unlock: r.get::<_, i64>("quick_unlock")? == 1,
        enrolled_at: r.get("enrolled_at")?,
        enrolled_with_credential: r.get("enrolled_with_credential")?,
        enrolled_node: r.get("enrolled_node")?,
        last_seen_at: r.get("last_seen_at")?,
        last_seen_node: r.get("last_seen_node")?,
        last_mp_login_at: r.get("last_mp_login_at")?,
        boot_marker: get_opt_array(r, "boot_marker")?,
        revoked_at: r.get("revoked_at")?,
        revoked_by: get_opt_id(r, "revoked_by")?,
        revoke_reason: match reason {
            None => None,
            Some(s) => Some(RevokeReason::parse(&s).ok_or_else(|| bad("devices.revoke_reason"))?),
        },
        enrolled_origin: r.get("enrolled_origin")?,
    })
}

/// The device with this id (any account).
pub fn get(conn: &Connection, device_id: &DeviceId) -> ApiResult<Option<DeviceRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLS} FROM devices WHERE device_id = ?1"),
            [&device_id.as_bytes()[..]],
            from_row,
        )
        .optional()?)
}

/// The device with this id **in this account** (`None` for another account's device).
pub fn get_for_account(
    conn: &Connection,
    account_id: &AccountId,
    device_id: &DeviceId,
) -> ApiResult<Option<DeviceRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLS} FROM devices WHERE device_id = ?1 AND account_id = ?2"),
            params![&device_id.as_bytes()[..], &account_id.as_bytes()[..]],
            from_row,
        )
        .optional()?)
}

/// Every device of the account, oldest first.
pub fn list(conn: &Connection, account_id: &AccountId) -> ApiResult<Vec<DeviceRow>> {
    let mut st = conn.prepare(&format!(
        "SELECT {COLS} FROM devices WHERE account_id = ?1 ORDER BY enrolled_at, device_id"
    ))?;
    let rows = st
        .query_map([&account_id.as_bytes()[..]], from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Inserts a new device row.
pub fn insert(conn: &Connection, d: &DeviceRow) -> ApiResult<()> {
    conn.execute(
        &format!(
            "INSERT INTO devices ({COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, \
             ?13, ?14, ?15, ?16, ?17, ?18)"
        ),
        params![
            &d.device_id.as_bytes()[..],
            &d.account_id.as_bytes()[..],
            d.name,
            d.platform.as_str(),
            d.sign_alg.code(),
            d.sign_pk,
            i64::from(d.quick_unlock),
            d.enrolled_at,
            d.enrolled_with_credential,
            d.enrolled_node,
            d.last_seen_at,
            d.last_seen_node,
            d.last_mp_login_at,
            d.boot_marker.as_ref().map(|b| &b[..]),
            d.revoked_at,
            d.revoked_by.as_ref().map(|b| &b.as_bytes()[..]),
            d.revoke_reason.map(RevokeReason::as_str),
            d.enrolled_origin,
        ],
    )?;
    Ok(())
}

/// Marks a device revoked (no-op if it already is). Ending its sessions and dropping its ceremonies
/// are separate calls ([`super::sessions::end_for_device`], [`super::ceremonies::delete_for_device`]).
pub fn revoke(
    conn: &Connection,
    device_id: &DeviceId,
    now: i64,
    by: Option<&DeviceId>,
    reason: RevokeReason,
) -> ApiResult<()> {
    conn.execute(
        "UPDATE devices SET revoked_at = ?2, revoked_by = ?3, revoke_reason = ?4
         WHERE device_id = ?1 AND revoked_at IS NULL",
        params![
            &device_id.as_bytes()[..],
            now,
            by.map(|b| &b.as_bytes()[..]),
            reason.as_str()
        ],
    )?;
    Ok(())
}

/// D74: replaces a device's key in place (api.md §4.10a): `sign_alg`, `sign_pk` and
/// `quick_unlock` (from [`quick_unlock_for`]). The caller checked everything else.
pub fn replace_key(
    conn: &Connection,
    device_id: &DeviceId,
    platform: Platform,
    alg: SignAlg,
    sign_pk: &[u8],
) -> ApiResult<()> {
    let n = conn.execute(
        "UPDATE devices SET sign_alg = ?2, sign_pk = ?3, quick_unlock = ?4
         WHERE device_id = ?1 AND revoked_at IS NULL",
        params![
            &device_id.as_bytes()[..],
            alg.code(),
            sign_pk,
            quick_unlock_for(platform, alg)
        ],
    )?;
    if n == 1 {
        Ok(())
    } else {
        Err(ApiError::not_found())
    }
}

/// Whether any device (of any account) has the key `sign_pk`.
pub fn key_in_use(conn: &Connection, sign_pk: &[u8]) -> ApiResult<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM devices WHERE sign_pk = ?1 LIMIT 1",
            params![sign_pk],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Updates `last_seen_at` / `last_seen_node` if the stored time is older than a minute.
pub fn touch_last_seen(
    conn: &Connection,
    device_id: &DeviceId,
    now: i64,
    node: &str,
) -> ApiResult<()> {
    conn.execute(
        "UPDATE devices SET last_seen_at = ?2, last_seen_node = ?3
         WHERE device_id = ?1 AND (last_seen_at IS NULL OR last_seen_at <= ?2 - ?4 OR last_seen_node IS NOT ?3)",
        params![&device_id.as_bytes()[..], now, node, LAST_SEEN_RESOLUTION_MS],
    )?;
    Ok(())
}

/// Records an MP login: `last_mp_login_at = now` and, if given, the `boot_marker` (native only).
pub fn set_mp_login(
    conn: &Connection,
    device_id: &DeviceId,
    now: i64,
    boot_marker: Option<&[u8; 16]>,
) -> ApiResult<()> {
    conn.execute(
        "UPDATE devices SET last_mp_login_at = ?2, boot_marker = ?3 WHERE device_id = ?1",
        params![&device_id.as_bytes()[..], now, boot_marker.map(|b| &b[..])],
    )?;
    Ok(())
}

/// MP changed on `except`: every other device of the account gets `last_mp_login_at = NULL`
/// (api.md §4.14, so quick unlock answers `mp_changed`).
pub fn clear_mp_login_except(
    conn: &Connection,
    account_id: &AccountId,
    except: &DeviceId,
) -> ApiResult<()> {
    conn.execute(
        "UPDATE devices SET last_mp_login_at = NULL WHERE account_id = ?1 AND device_id != ?2",
        params![&account_id.as_bytes()[..], &except.as_bytes()[..]],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_unlock_inference() {
        assert!(quick_unlock_for(Platform::Ios, SignAlg::Ed25519));
        assert!(quick_unlock_for(Platform::Android, SignAlg::P256));
        assert!(quick_unlock_for(Platform::Linux, SignAlg::P256));
        assert!(!quick_unlock_for(Platform::Linux, SignAlg::Ed25519));
        assert!(quick_unlock_for(Platform::Windows, SignAlg::P256));
        assert!(!quick_unlock_for(Platform::Windows, SignAlg::Ed25519));
        assert!(!quick_unlock_for(Platform::Web, SignAlg::P256));
        assert!(!quick_unlock_for(Platform::Extension, SignAlg::P256));
    }
}
