//! Keyless mode (crypto §26, api.md §19, D76, D83–D85): the account mode, delayed actions, device
//! approvals, seniority, freezing and the device facts they depend on.
//!
//! The server enforces everything here; clients only show banners and countdowns (crypto §26.9).

pub mod actions;
pub mod approvals;
pub mod claim;
pub mod downgrade;
pub mod register;

use pvault_core::device::SignAlg;
use pvault_core::encoding::{AccountId, DeviceId};
use rusqlite::{Connection, OptionalExtension, params};

use crate::auth::session::SessionCtx;
use crate::db::devices;
use crate::error::{ApiError, ApiResult};
use crate::http::role::{Platform, Role};
use crate::policy::ServerPolicyConfig;

/// The account mode as the server stores it (data-model §20.1 `accounts.mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// At least one active security key.
    Keyed,
    /// No security key (keyless mode, crypto §26).
    Keyless,
}

/// The stored mode of an account.
pub fn mode(conn: &Connection, account: &AccountId) -> ApiResult<Mode> {
    let m: Option<String> = conn
        .query_row(
            "SELECT mode FROM accounts WHERE account_id = ?1",
            [&account.as_bytes()[..]],
            |r| r.get(0),
        )
        .optional()?;
    Ok(if m.as_deref() == Some("keyless") {
        Mode::Keyless
    } else {
        Mode::Keyed
    })
}

/// Sets the stored mode (only crypto §26.6's transitions call this) and the delay that goes with it.
pub fn set_mode(
    conn: &Connection,
    account: &AccountId,
    mode: Mode,
    delay_s: Option<i64>,
) -> ApiResult<()> {
    conn.execute(
        "UPDATE accounts SET mode = ?2, action_delay_s = ?3 WHERE account_id = ?1",
        params![
            &account.as_bytes()[..],
            match mode {
                Mode::Keyed => "keyed",
                Mode::Keyless => "keyless",
            },
            delay_s
        ],
    )?;
    Ok(())
}

/// The account's delay in force (crypto §26.3.1): its own value, lifted to the server's
/// `keyless.delay_min` (a later-raised minimum lifts it at once, install-policy §3.3).
pub fn delay_s(
    conn: &Connection,
    account: &AccountId,
    policy: &ServerPolicyConfig,
) -> ApiResult<i64> {
    let v: Option<i64> = conn
        .query_row(
            "SELECT action_delay_s FROM accounts WHERE account_id = ?1",
            [&account.as_bytes()[..]],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    Ok(v.unwrap_or(policy.keyless_delay_default_s)
        .max(policy.keyless_delay_min_s))
}

/// The keyless facts of a device (data-model §20.1 columns added by migration 11).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeviceFacts {
    /// `approval_pk` (65 B SEC1), when the device has an approval key.
    pub approval_pk: Option<Vec<u8>>,
    /// `attested`.
    pub attested: bool,
    /// `attestation_format`.
    pub attestation_format: Option<String>,
    /// `attestation_revocation`.
    pub attestation_revocation: Option<String>,
    /// `ek_allowlisted`.
    pub ek_allowlisted: bool,
    /// `app_attest_key_id`.
    pub app_attest_key_id: Option<Vec<u8>>,
    /// `app_attest_pk`.
    pub app_attest_pk: Option<Vec<u8>>,
    /// `app_attest_counter`.
    pub app_attest_counter: Option<i64>,
}

/// The keyless facts of `device`.
pub fn facts(conn: &Connection, device: &DeviceId) -> ApiResult<DeviceFacts> {
    Ok(conn
        .query_row(
            "SELECT approval_pk, attested, attestation_format, attestation_revocation, ek_allowlisted,
                    app_attest_key_id, app_attest_pk, app_attest_counter
             FROM devices WHERE device_id = ?1",
            [&device.as_bytes()[..]],
            |r| {
                Ok(DeviceFacts {
                    approval_pk: r.get(0)?,
                    attested: r.get::<_, i64>(1)? != 0,
                    attestation_format: r.get(2)?,
                    attestation_revocation: r.get(3)?,
                    ek_allowlisted: r.get::<_, i64>(4)? != 0,
                    app_attest_key_id: r.get(5)?,
                    app_attest_pk: r.get(6)?,
                    app_attest_counter: r.get(7)?,
                })
            },
        )
        .optional()?
        .unwrap_or_default())
}

/// Drops a device's approval key (row 69 with a new device key, D92 Q-A).
pub fn clear_approval_key(conn: &Connection, device: &DeviceId) -> ApiResult<()> {
    conn.execute(
        "UPDATE devices SET approval_alg = NULL, approval_pk = NULL WHERE device_id = ?1",
        [&device.as_bytes()[..]],
    )?;
    Ok(())
}

/// Stores a device's approval key.
pub fn set_approval_key(conn: &Connection, device: &DeviceId, pk: &[u8]) -> ApiResult<()> {
    conn.execute(
        "UPDATE devices SET approval_alg = 2, approval_pk = ?2 WHERE device_id = ?1",
        params![&device.as_bytes()[..], pk],
    )?;
    Ok(())
}

/// What a verified attestation adds to the device row (crypto §26.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationRecord {
    /// `tpm` / `android-key` / `apple-appattest`.
    pub format: &'static str,
    /// SHA-256 of the evidence JSON.
    pub digest: [u8; 32],
    /// TPM: `checked` / `unchecked` (D87).
    pub revocation: Option<&'static str>,
    /// TPM: the EK passed through the allowlist (D84 (a)).
    pub ek_allowlisted: bool,
    /// App Attest: key id, public key, counter.
    pub app_attest: Option<(Vec<u8>, Vec<u8>, i64)>,
}

impl AttestationRecord {
    /// For a delayed `approval_key` action's parameters (applied later).
    pub fn to_json(&self) -> serde_json::Value {
        use pvault_core::encoding::encode_b64url;
        serde_json::json!({
            "format": self.format,
            "digest": encode_b64url(&self.digest),
            "revocation": self.revocation,
            "ek_allowlisted": self.ek_allowlisted,
            "app_attest": self.app_attest.as_ref().map(|(k, p, n)| {
                serde_json::json!({ "key_id": encode_b64url(k), "pk": encode_b64url(p), "counter": n })
            }),
        })
    }

    /// The inverse of [`Self::to_json`] (`None` if it doesn't parse).
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        use pvault_core::encoding::{decode_b64url, decode_b64url_array};
        let format = match v.get("format")?.as_str()? {
            "tpm" => "tpm",
            "android-key" => "android-key",
            "apple-appattest" => "apple-appattest",
            _ => return None,
        };
        let revocation = match v.get("revocation").and_then(|r| r.as_str()) {
            Some("checked") => Some("checked"),
            Some("unchecked") => Some("unchecked"),
            Some(_) => return None,
            None => None,
        };
        let app_attest = match v.get("app_attest") {
            Some(a) if !a.is_null() => Some((
                decode_b64url(a.get("key_id")?.as_str()?).ok()?,
                decode_b64url(a.get("pk")?.as_str()?).ok()?,
                a.get("counter")?.as_i64()?,
            )),
            _ => None,
        };
        Some(Self {
            format,
            digest: decode_b64url_array(v.get("digest")?.as_str()?).ok()?,
            revocation,
            ek_allowlisted: v.get("ek_allowlisted")?.as_bool()?,
            app_attest,
        })
    }
}

/// Records a verified attestation on a device (never falls back to unattested, D84).
pub fn set_attested(
    conn: &Connection,
    device: &DeviceId,
    rec: &AttestationRecord,
    now: i64,
) -> ApiResult<()> {
    let (kid, kpk, ctr) = match &rec.app_attest {
        Some((a, b, c)) => (Some(a.clone()), Some(b.clone()), Some(*c)),
        None => (None, None, None),
    };
    conn.execute(
        "UPDATE devices SET attested = 1, attestation_format = ?2, attested_at = ?3, attestation_digest = ?4,
             attestation_revocation = ?5, ek_allowlisted = ?6,
             app_attest_key_id = COALESCE(?7, app_attest_key_id), app_attest_pk = COALESCE(?8, app_attest_pk),
             app_attest_counter = COALESCE(?9, app_attest_counter)
         WHERE device_id = ?1",
        params![
            &device.as_bytes()[..],
            rec.format,
            now,
            &rec.digest[..],
            rec.revocation,
            i64::from(rec.ek_allowlisted),
            kid,
            kpk,
            ctr
        ],
    )?;
    Ok(())
}

/// Native platforms of crypto §26.2 (`linux`, `cli`, `windows`, `macos`, `ios`, `android`).
pub fn is_native(p: Platform) -> bool {
    p.role() == Role::Native
}

/// Whether Windows devices may approve, cancel and start on keyless accounts: `false` until the
/// Windows attestation spike (PLAN IP-5a, D84 GAP-ATT-4) passes.
pub const WINDOWS_APPROVERS: bool = false;

/// The platforms that may enrol on a keyless account **sign-in only** without attestation
/// (crypto §26.11, D84/D85): iOS (free build), macOS, Windows (until the IP-5a spike passes).
pub fn may_be_sign_in_only(p: Platform) -> bool {
    matches!(p, Platform::Ios | Platform::Macos | Platform::Windows)
}

/// The checks before a keyless start, cancel or approve (api.md §19.2, §19.3): native, hardware
/// key, attested (not sign-in only), and not frozen by a senior device's open revoke.
pub fn require_approver(conn: &Connection, ctx: &SessionCtx, now: i64) -> ApiResult<DeviceFacts> {
    if ctx.role != Role::Native {
        return Err(ApiError::native_app_required(ctx.role.as_str()));
    }
    if ctx.sign_alg != SignAlg::P256 {
        return Err(ApiError::hardware_key_required());
    }
    // D84 GAP-ATT-4: Windows is sign-in only on keyless accounts until the IP-5a spike passes, even
    // with recorded TPM evidence (review 2026-11-26).
    if ctx.platform == Platform::Windows && !WINDOWS_APPROVERS {
        return Err(ApiError::attestation_required()
            .with_details(serde_json::json!({ "reason": "windows_sign_in_only" })));
    }
    let f = facts(conn, &ctx.device_id)?;
    if !f.attested {
        return Err(ApiError::attestation_required());
    }
    if frozen(conn, &ctx.account_id, &ctx.device_id, now)? {
        return Err(ApiError::device_under_revocation());
    }
    Ok(f)
}

/// The answer when a keyless-only step (a delayed-action start, the immediate keyless policy change)
/// finds the account keyed inside its write transaction (IP-9 review M1, D94): a `key_add` applied
/// since the route looked. `403 forbidden {reason: "keyed_account", use: "stepup"}`, as row 67 answers
/// a keyed account.
pub fn keyed_account() -> ApiError {
    ApiError::forbidden()
        .with_details(serde_json::json!({ "reason": "keyed_account", "use": "stepup" }))
}

/// The answer when a keyed step finds the account keyless inside its write transaction (the last key
/// was removed since the route looked): `409 keyless_account {use: "delayed_action"}` (api.md §19.1).
pub fn keyless_account() -> ApiError {
    ApiError::keyless_account().with_details(serde_json::json!({ "use": "delayed_action" }))
}

/// In a write transaction: the mode the route chose (`keyless`) must still be the account's mode
/// after the lazy settle (IP-9 review M1, D94). Else [`keyed_account`] / [`keyless_account`].
pub fn require_mode_now(
    conn: &Connection,
    account: &AccountId,
    policy: &ServerPolicyConfig,
    keyless: bool,
    now: i64,
) -> ApiResult<()> {
    match (keyless, actions::keyless_now(conn, account, policy, now)?) {
        (true, false) => Err(keyed_account()),
        (false, true) => Err(keyless_account()),
        _ => Ok(()),
    }
}

/// The device checks of a cancel or approve, repeated inside the write transaction after the lazy
/// settle (orchestrator, D89 round 2; IP-9 review L1 for approve): the device isn't revoked (a revoke
/// applied by this settle), [`require_approver`] (attested, hardware, not frozen by a senior revoke
/// started meanwhile), and its approval key is still the one the signature was checked with.
pub fn recheck_approver(
    conn: &Connection,
    ctx: &SessionCtx,
    policy: &ServerPolicyConfig,
    checked_pk: Option<&[u8]>,
    now: i64,
) -> ApiResult<DeviceFacts> {
    actions::settle_account(conn, &ctx.account_id, policy, now)?;
    let d = devices::get(conn, &ctx.device_id)?.ok_or_else(ApiError::unauthenticated)?;
    if let Some(at) = d.revoked_at {
        return Err(ApiError::device_revoked(
            d.revoke_reason
                .unwrap_or(devices::RevokeReason::User)
                .as_str(),
            at,
        ));
    }
    let fresh = require_approver(conn, ctx, now)?;
    if fresh.approval_pk.as_deref() != checked_pk {
        return Err(ApiError::approval_required());
    }
    Ok(fresh)
}

/// Whether `device` is the target of an open `revoke` started by a device senior to it (crypto
/// §26.3.2 "Freezing a device under revocation").
pub fn frozen(
    conn: &Connection,
    account: &AccountId,
    device: &DeviceId,
    _now: i64,
) -> ApiResult<bool> {
    let starters: Vec<Vec<u8>> = {
        let mut st = conn.prepare(
            "SELECT started_by_device FROM delayed_actions
             WHERE account_id = ?1 AND kind = 'revoke' AND target = ?2 AND state IN ('pending', 'ready')",
        )?;
        st.query_map(
            params![&account.as_bytes()[..], &device.as_bytes()[..]],
            |r| r.get(0),
        )?
        .collect::<Result<_, _>>()?
    };
    for s in starters {
        let Ok(arr) = <[u8; 16]>::try_from(s.as_slice()) else {
            continue;
        };
        if senior(conn, &DeviceId::from_bytes(arr), device)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `a` is senior to `b`: a native hardware device enrolled strictly earlier (crypto
/// §26.3.2; a D74 key upgrade keeps `enrolled_at`, a device made by a recovery dates from it).
pub fn senior(conn: &Connection, a: &DeviceId, b: &DeviceId) -> ApiResult<bool> {
    let (Some(da), Some(db)) = (devices::get(conn, a)?, devices::get(conn, b)?) else {
        return Ok(false);
    };
    Ok(!da.is_revoked()
        && is_native(da.platform)
        && da.sign_alg == SignAlg::P256
        && da.enrolled_at < db.enrolled_at)
}
