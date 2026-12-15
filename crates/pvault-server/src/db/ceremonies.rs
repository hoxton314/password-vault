//! `ceremonies` (data-model §5.2): pending sign-up key registrations, enrolments, web logins,
//! step-ups and key additions. The WebAuthn ceremony itself (options, verification with `webauthn-rs`)
//! belongs to the sign-up/WebAuthn feature; this is the storage it uses.

use pvault_core::device::SessionId;
use pvault_core::encoding::{AccountId, DeviceId};
use rusqlite::{Connection, OptionalExtension, Row, params};

use super::{get_array, get_opt_array, get_opt_id};
use crate::error::ApiResult;

/// Ceremony TTL (api.md §4.5: 5 min).
pub const CEREMONY_TTL_MS: i64 = 5 * 60 * 1000;
/// Rows are deleted this long after expiry (data-model §5.2: 24 h).
pub const CEREMONY_KEEP_AFTER_EXPIRY_MS: i64 = 24 * 3600 * 1000;

/// `ceremonies.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeremonyKind {
    /// Sign-up key registration.
    SignupRegister,
    /// Device enrolment.
    Enrol,
    /// Web-viewer login (D43).
    Login,
    /// Step-up (D42).
    Stepup,
    /// Add a security key.
    KeyAdd,
}

impl CeremonyKind {
    /// Stored / API string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SignupRegister => "signup_register",
            Self::Enrol => "enrol",
            Self::Login => "login",
            Self::Stepup => "stepup",
            Self::KeyAdd => "key_add",
        }
    }

    /// Parses the stored string.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "signup_register" => Some(Self::SignupRegister),
            "enrol" => Some(Self::Enrol),
            "login" => Some(Self::Login),
            "stepup" => Some(Self::Stepup),
            "key_add" => Some(Self::KeyAdd),
            _ => None,
        }
    }
}

/// One `ceremonies` row.
#[derive(Debug, Clone)]
pub struct CeremonyRow {
    /// `ceremony_id` (16 B server RNG; not a bearer credential, api.md §4.5).
    pub ceremony_id: [u8; 16],
    /// Account (NULL during sign-up).
    pub account_id: Option<AccountId>,
    /// Kind.
    pub kind: CeremonyKind,
    /// Step-up purpose name (api.md §4.9).
    pub purpose: Option<String>,
    /// Groups a sign-up's or a post-recovery window's registrations (CR-4).
    pub window_id: Option<[u8; 16]>,
    /// Created after a valid `AuthKey`, session or setup token (CR-18 rate-limit rule).
    pub authenticated: bool,
    /// Bound device.
    pub device_id: Option<DeviceId>,
    /// Bound device name.
    pub device_name: Option<String>,
    /// Bound device platform string.
    pub platform: Option<String>,
    /// Bound device `sign_alg` code.
    pub sign_alg: Option<u8>,
    /// Bound device public key.
    pub sign_pk: Option<Vec<u8>>,
    /// Step-up / key add: the session that may consume the result.
    pub session_id: Option<SessionId>,
    /// `key_remove`: the key that may not satisfy the step-up.
    pub exclude_credential: Option<Vec<u8>>,
    /// Step-up target, copied to `sessions.stepup_target` on success.
    pub stepup_target: Option<Vec<u8>>,
    /// Web login: the `login` challenge this ceremony is bound to (SPEC-DEVIATION, see schema).
    pub bound_challenge: Option<[u8; 32]>,
    /// Opaque WebAuthn state.
    pub webauthn_state: Vec<u8>,
    /// Satisfied at, ms.
    pub satisfied_at: Option<i64>,
    /// Credential that satisfied it.
    pub satisfied_credential: Option<Vec<u8>>,
    /// `clientDataJSON.origin` of the satisfying response.
    pub satisfied_origin: Option<String>,
    /// Verified new credential (registrations), committed at finish.
    pub attestation_result: Option<Vec<u8>>,
    /// Created, ms.
    pub created_at: i64,
    /// Expires, ms.
    pub expires_at: i64,
    /// Consumed, ms.
    pub consumed_at: Option<i64>,
    /// Creating node.
    pub created_node: String,
}

const COLS: &str = "ceremony_id, account_id, kind, purpose, window_id, authenticated, device_id, \
     device_name, platform, sign_alg, sign_pk, session_id, exclude_credential, stepup_target, \
     bound_challenge, webauthn_state, satisfied_at, satisfied_credential, satisfied_origin, \
     attestation_result, created_at, expires_at, consumed_at, created_node";

fn from_row(r: &Row<'_>) -> rusqlite::Result<CeremonyRow> {
    let kind: String = r.get("kind")?;
    Ok(CeremonyRow {
        ceremony_id: get_array(r, "ceremony_id")?,
        account_id: get_opt_id(r, "account_id")?,
        kind: CeremonyKind::parse(&kind).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, "kind".into())
        })?,
        purpose: r.get("purpose")?,
        window_id: get_opt_array(r, "window_id")?,
        authenticated: r.get::<_, i64>("authenticated")? == 1,
        device_id: get_opt_id(r, "device_id")?,
        device_name: r.get("device_name")?,
        platform: r.get("platform")?,
        sign_alg: r.get("sign_alg")?,
        sign_pk: r.get("sign_pk")?,
        session_id: get_opt_id(r, "session_id")?,
        exclude_credential: r.get("exclude_credential")?,
        stepup_target: r.get("stepup_target")?,
        bound_challenge: get_opt_array(r, "bound_challenge")?,
        webauthn_state: r.get("webauthn_state")?,
        satisfied_at: r.get("satisfied_at")?,
        satisfied_credential: r.get("satisfied_credential")?,
        satisfied_origin: r.get("satisfied_origin")?,
        attestation_result: r.get("attestation_result")?,
        created_at: r.get("created_at")?,
        expires_at: r.get("expires_at")?,
        consumed_at: r.get("consumed_at")?,
        created_node: r.get("created_node")?,
    })
}

/// Inserts a ceremony.
pub fn insert(conn: &Connection, c: &CeremonyRow) -> ApiResult<()> {
    conn.execute(
        &format!(
            "INSERT INTO ceremonies ({COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, \
             ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24)"
        ),
        params![
            &c.ceremony_id[..],
            c.account_id.as_ref().map(|a| &a.as_bytes()[..]),
            c.kind.as_str(),
            c.purpose,
            c.window_id.as_ref().map(|w| &w[..]),
            i64::from(c.authenticated),
            c.device_id.as_ref().map(|d| &d.as_bytes()[..]),
            c.device_name,
            c.platform,
            c.sign_alg,
            c.sign_pk,
            c.session_id.as_ref().map(|s| &s.as_bytes()[..]),
            c.exclude_credential,
            c.stepup_target,
            c.bound_challenge.as_ref().map(|b| &b[..]),
            c.webauthn_state,
            c.satisfied_at,
            c.satisfied_credential,
            c.satisfied_origin,
            c.attestation_result,
            c.created_at,
            c.expires_at,
            c.consumed_at,
            c.created_node,
        ],
    )?;
    Ok(())
}

/// Reads a ceremony.
pub fn get(conn: &Connection, ceremony_id: &[u8; 16]) -> ApiResult<Option<CeremonyRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLS} FROM ceremonies WHERE ceremony_id = ?1"),
            [&ceremony_id[..]],
            from_row,
        )
        .optional()?)
}

/// Every ceremony of a window (sign-up / post-recovery registrations), oldest first.
pub fn list_window(conn: &Connection, window_id: &[u8; 16]) -> ApiResult<Vec<CeremonyRow>> {
    let mut st = conn.prepare(&format!(
        "SELECT {COLS} FROM ceremonies WHERE window_id = ?1 ORDER BY created_at, ceremony_id"
    ))?;
    let rows = st
        .query_map([&window_id[..]], from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Records a verified assertion/attestation. Only an unsatisfied, unconsumed, unexpired ceremony is
/// updated; returns whether it was.
#[allow(clippy::too_many_arguments)]
pub fn mark_satisfied(
    conn: &Connection,
    ceremony_id: &[u8; 16],
    now: i64,
    credential_id: &[u8],
    origin: &str,
    attestation_result: Option<&[u8]>,
    new_webauthn_state: Option<&[u8]>,
) -> ApiResult<bool> {
    Ok(conn.execute(
        "UPDATE ceremonies SET satisfied_at = ?2, satisfied_credential = ?3, satisfied_origin = ?4,
             attestation_result = COALESCE(?5, attestation_result),
             webauthn_state = COALESCE(?6, webauthn_state)
         WHERE ceremony_id = ?1 AND satisfied_at IS NULL AND consumed_at IS NULL AND expires_at > ?2",
        params![
            &ceremony_id[..],
            now,
            credential_id,
            origin,
            attestation_result,
            new_webauthn_state
        ],
    )? == 1)
}

/// Consumes a satisfied ceremony (single use). Returns whether this call consumed it.
pub fn consume(conn: &Connection, ceremony_id: &[u8; 16], now: i64) -> ApiResult<bool> {
    Ok(conn.execute(
        "UPDATE ceremonies SET consumed_at = ?2
         WHERE ceremony_id = ?1 AND consumed_at IS NULL AND satisfied_at IS NOT NULL",
        params![&ceremony_id[..], now],
    )? == 1)
}

/// Records the account mode a `key_add` ceremony was begun under (D105 (a); migration 0017).
pub fn set_begun_keyless(
    conn: &Connection,
    ceremony_id: &[u8; 16],
    keyless: bool,
) -> ApiResult<()> {
    conn.execute(
        "UPDATE ceremonies SET begun_keyless = ?2 WHERE ceremony_id = ?1",
        params![&ceremony_id[..], i64::from(keyless)],
    )?;
    Ok(())
}

/// The mode a `key_add` ceremony was begun under: `Some(true)` keyless, `Some(false)` keyed, `None`
/// if the row doesn't say (another kind, or a row from before migration 0017).
pub fn begun_keyless(conn: &Connection, ceremony_id: &[u8; 16]) -> ApiResult<Option<bool>> {
    let v: Option<Option<i64>> = conn
        .query_row(
            "SELECT begun_keyless FROM ceremonies WHERE ceremony_id = ?1",
            [&ceremony_id[..]],
            |r| r.get(0),
        )
        .optional()?;
    Ok(v.flatten().map(|v| v == 1))
}

/// Ends the account's open (unconsumed, unexpired) `key_add` ceremonies: they expire now (D105 (a):
/// an applied `key_add` voids what was begun under keyless rules). Returns how many.
pub fn end_open_key_adds(conn: &Connection, account_id: &AccountId, now: i64) -> ApiResult<usize> {
    Ok(conn.execute(
        "UPDATE ceremonies SET expires_at = ?2
         WHERE account_id = ?1 AND kind = 'key_add' AND consumed_at IS NULL AND expires_at > ?2",
        params![&account_id.as_bytes()[..], now],
    )?)
}

/// Drops every ceremony bound to a device (revocation, api.md §4.10).
pub fn delete_for_device(conn: &Connection, device_id: &DeviceId) -> ApiResult<usize> {
    Ok(conn.execute(
        "DELETE FROM ceremonies WHERE device_id = ?1",
        [&device_id.as_bytes()[..]],
    )?)
}

/// Drops every ceremony of the account (recovery finish, api.md §4.12).
pub fn delete_for_account(conn: &Connection, account_id: &AccountId) -> ApiResult<usize> {
    Ok(conn.execute(
        "DELETE FROM ceremonies WHERE account_id = ?1",
        [&account_id.as_bytes()[..]],
    )?)
}

/// Housekeeping: deletes rows 24 h after expiry.
pub fn delete_old(conn: &Connection, now: i64) -> ApiResult<usize> {
    Ok(conn.execute(
        "DELETE FROM ceremonies WHERE expires_at < ?1",
        [now - CEREMONY_KEEP_AFTER_EXPIRY_MS],
    )?)
}
