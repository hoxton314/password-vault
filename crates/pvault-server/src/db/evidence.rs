//! `evidence_events` (migration 0012; orchestrator decision 2026-11-25, owner to confirm): the
//! evidence behind a keyless downgrade and a keyed `policy` step-up write, i.e. the step-up WebAuthn
//! assertion that authorised it, stored verbatim with the nonce its challenge was derived from
//! (crypto §8.2). Other devices fetch it with `GET /v1/account/events/{event_id}` (api.md §19.4) and
//! verify the assertion locally against the key they already know; the server only stores it.

use pvault_core::device::SessionId;
use pvault_core::encoding::{AccountId, DeviceId, encode_b64url};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use crate::error::{ApiError, ApiResult};

/// How long an evidence event is kept: the 180-day re-anchor window (no other retention is specified
/// for the remembered account-policy evidence).
pub const RETENTION_MS: i64 = 180 * 86_400_000;

/// What the event records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceKind {
    /// The last security key was removed: the account became keyless (crypto §26.6).
    KeylessDowngrade,
    /// A keyed account loosened its policy with a `policy` step-up (api.md row 26).
    PolicyStepUp,
    /// A keyed account added a key with a bound `key_add` step-up (D88, crypto §8.2): the
    /// assertion also carries the key's `registration` (`client_data_json`, `attestation_object`).
    KeyAdd,
    /// A keyed account removed a key (not the last) with a `key_remove` step-up made with another
    /// key (api.md §4.11): the evidence the removing device cites as the key entry's
    /// `removed_evidence` (data-model §20.1; IP-9 weakness 3, D97).
    KeyRemove,
}

impl EvidenceKind {
    /// Wire / column name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KeylessDowngrade => "keyless_downgrade",
            Self::PolicyStepUp => "policy_step_up",
            Self::KeyAdd => "key_add",
            Self::KeyRemove => "key_remove",
        }
    }
}

/// Records an event from the session's current step-up record (call **before** the step-up is
/// consumed, in the same transaction) and returns its id. A record without an assertion (set
/// directly rather than by a ceremony: tests, or a ceremony begun before the upgrade) has nothing to
/// prove, so no event is recorded (`None`) and the answer carries no `event_id`.
#[allow(clippy::too_many_arguments)]
pub fn record_from_session(
    conn: &Connection,
    event_id: [u8; 16],
    account: &AccountId,
    session: &SessionId,
    device: &DeviceId,
    kind: EvidenceKind,
    purpose: &str,
    target: Option<&[u8]>,
    now: i64,
) -> ApiResult<Option<[u8; 16]>> {
    record_from_session_with(
        conn, event_id, account, session, device, kind, purpose, target, None, now,
    )
}

/// [`record_from_session`], with `registration` added to the stored assertion (the `key_add`
/// evidence of D88: `{client_data_json, attestation_object}` of the new key's registration).
#[allow(clippy::too_many_arguments)]
pub fn record_from_session_with(
    conn: &Connection,
    event_id: [u8; 16],
    account: &AccountId,
    session: &SessionId,
    device: &DeviceId,
    kind: EvidenceKind,
    purpose: &str,
    target: Option<&[u8]>,
    registration: Option<&Value>,
    now: i64,
) -> ApiResult<Option<[u8; 16]>> {
    let Some((nonce, assertion)) = super::sessions::stepup_evidence(conn, session)? else {
        return Ok(None);
    };
    let assertion = match registration {
        None => assertion,
        Some(r) => {
            let mut v: Value =
                serde_json::from_str(&assertion).map_err(|_| ApiError::internal())?;
            let obj = v.as_object_mut().ok_or_else(ApiError::internal)?;
            obj.insert("registration".into(), r.clone());
            v.to_string()
        }
    };
    conn.execute(
        "INSERT INTO evidence_events (event_id, account_id, kind, target, at, device_id, purpose, nonce, assertion)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            &event_id[..],
            &account.as_bytes()[..],
            kind.as_str(),
            target,
            now,
            &device.as_bytes()[..],
            purpose,
            nonce,
            assertion,
        ],
    )?;
    Ok(Some(event_id))
}

/// The event as `GET /v1/account/events/{event_id}` returns it, or `None` (unknown, another
/// account's, or pruned).
pub fn get(
    conn: &Connection,
    account: &AccountId,
    event_id: &[u8; 16],
) -> ApiResult<Option<Value>> {
    let row = conn
        .query_row(
            "SELECT kind, target, at, device_id, purpose, nonce, assertion FROM evidence_events
             WHERE event_id = ?1 AND account_id = ?2",
            params![&event_id[..], &account.as_bytes()[..]],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<Vec<u8>>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<Vec<u8>>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<Vec<u8>>>(5)?,
                    r.get::<_, String>(6)?,
                ))
            },
        )
        .optional()?;
    let Some((kind, target, at, device, purpose, nonce, assertion)) = row else {
        return Ok(None);
    };
    let assertion: Value = serde_json::from_str(&assertion).map_err(|_| ApiError::internal())?;
    Ok(Some(json!({
        "event_id": encode_b64url(event_id),
        "kind": kind,
        "target": target.map(|t| encode_b64url(&t)),
        "at": at,
        "device_id": device.map(|d| encode_b64url(&d)),
        "purpose": purpose,
        "nonce": nonce.map(|n| encode_b64url(&n)),
        "assertion": assertion,
    })))
}

/// Most ids [`ids_for_target`] returns.
pub const MAX_FOR_TARGET: u32 = 16;

/// The ids of the account's events of `kind` for `target`, newest first, at most
/// [`MAX_FOR_TARGET`] (api.md §19.4, D97 review F2: a device that finds a key gone looks up its
/// removal evidence).
pub fn ids_for_target(
    conn: &Connection,
    account: &AccountId,
    kind: EvidenceKind,
    target: &[u8],
) -> ApiResult<Vec<[u8; 16]>> {
    let mut st = conn.prepare(
        "SELECT event_id FROM evidence_events WHERE account_id = ?1 AND kind = ?2 AND target = ?3
         ORDER BY at DESC, event_id LIMIT ?4",
    )?;
    let rows = st.query_map(
        params![
            &account.as_bytes()[..],
            kind.as_str(),
            target,
            MAX_FOR_TARGET
        ],
        |r| r.get::<_, Vec<u8>>(0),
    )?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?.try_into().map_err(|_| ApiError::internal())?);
    }
    Ok(out)
}

/// Deletes events older than [`RETENTION_MS`]; returns how many.
pub fn prune(conn: &Connection, now: i64) -> ApiResult<usize> {
    Ok(conn.execute(
        "DELETE FROM evidence_events WHERE at < ?1",
        [now.saturating_sub(RETENTION_MS)],
    )?)
}
