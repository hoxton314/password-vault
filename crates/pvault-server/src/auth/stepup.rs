//! Step-up records (D42; api.md §4.9; crypto §8.2) on top of `pvault_core::device::{check_step_up,
//! required_step_up}`. The core decides which purpose and target an operation needs and whether a
//! record covers it (same session, purpose, exact target, ≤ 5 min); this module stores the record on
//! the session (`stepup_at`, `stepup_purpose`, `stepup_target`, `stepup_credential`) and consumes it
//! in the operation's own transaction.
//!
//! Flow: `stepup/begin` validates `{purpose, target?, exclude_credential_id?}` with
//! [`validate_begin`] and creates the ceremony; the ceremony POST calls [`record`] when the assertion
//! verifies; the operation calls [`check_and_consume`] with its verified [`DeviceOpMessage`].

use pvault_core::device::{
    DeviceOpMessage, OpCode, OpTarget, STEP_UP_MAX_AGE_MS, SessionId, StepUpPurpose, StepUpRecord,
    check_step_up, required_step_up,
};
use rusqlite::Connection;
use serde_json::json;

use crate::clock::as_core_ms;
use crate::db::sessions;
use crate::error::{ApiError, ApiResult};

/// The op code whose `target` kind a purpose's target has (`revoke` → device id, `key_remove` →
/// credential id, `recover_cancel` → recovery id); `None` for purposes without a target.
pub const fn target_op(purpose: StepUpPurpose) -> Option<OpCode> {
    match purpose {
        StepUpPurpose::Revoke => Some(OpCode::RevokeDevice),
        StepUpPurpose::KeyRemove => Some(OpCode::SecurityKeyDelete),
        StepUpPurpose::RecoverCancel => Some(OpCode::RecoveryCancel),
        StepUpPurpose::DeviceKey => Some(OpCode::DeviceKey),
        // api.md §19.3 row 66: the target is the caller's own device.
        StepUpPurpose::ApprovalKey => Some(OpCode::ApprovalKey),
        // IP-4: optional, the record's `params_hash` a keyed loosening is for (crypto §8.2).
        StepUpPurpose::Policy => Some(OpCode::AccountPolicy),
        // IP-4 (D88): optional, SHA-256 of the registration challenge a bound key add is for.
        StepUpPurpose::KeyAdd => Some(OpCode::SecurityKeyBegin),
        _ => None,
    }
}

/// A validated `stepup/begin` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeginTarget {
    /// The purpose.
    pub purpose: StepUpPurpose,
    /// The target bytes to store on the ceremony (`ceremonies.stepup_target`), `None` for purposes
    /// without one.
    pub target: Option<Vec<u8>>,
    /// For `key_remove`: the credential that may not satisfy the step-up (`allowCredentials` minus it).
    pub exclude_credential_id: Option<Vec<u8>>,
}

/// Validates `stepup/begin`'s `{purpose, target?, exclude_credential_id?}` (api.md §4.9 table):
/// `target` is **required** for `revoke`, `key_remove`, `recover_cancel`, `device_key` (D74) and
/// **must be absent** for
/// every other purpose (400 `bad_request`); its length must fit (16 B ids, 1–1023 B credential id).
/// For `key_remove`, `target` and `exclude_credential_id` must be equal; if only one is sent it is
/// copied to the other. `exclude_credential_id` is refused for other purposes.
pub fn validate_begin(
    purpose: &str,
    target: Option<Vec<u8>>,
    exclude_credential_id: Option<Vec<u8>>,
) -> ApiResult<BeginTarget> {
    let purpose = StepUpPurpose::from_name(purpose).ok_or_else(ApiError::bad_request)?;
    let (target, exclude) = match purpose {
        StepUpPurpose::KeyRemove => match (target, exclude_credential_id) {
            (Some(t), Some(e)) if t == e => (Some(t), Some(e)),
            (Some(_), Some(_)) | (None, None) => return Err(ApiError::bad_request()),
            (Some(t), None) => (Some(t.clone()), Some(t)),
            (None, Some(e)) => (Some(e.clone()), Some(e)),
        },
        _ if exclude_credential_id.is_some() => return Err(ApiError::bad_request()),
        _ => (target, None),
    };
    match (target_op(purpose), &target) {
        (Some(op), Some(t)) => {
            OpTarget::from_bytes(op, t).map_err(|_| ApiError::bad_request())?;
        }
        (None, None) | (Some(OpCode::AccountPolicy | OpCode::SecurityKeyBegin), None) => {}
        _ => return Err(ApiError::bad_request()),
    }
    Ok(BeginTarget {
        purpose,
        target,
        exclude_credential_id: exclude,
    })
}

/// Stores a verified step-up on the session (called when the step-up ceremony's assertion verifies;
/// `target` is the ceremony's `stepup_target`). Replaces any earlier record of the session.
pub fn record(
    conn: &Connection,
    session_id: &SessionId,
    purpose: StepUpPurpose,
    target: Option<&[u8]>,
    credential_id: &[u8],
    now: i64,
) -> ApiResult<()> {
    sessions::set_stepup(conn, session_id, now, purpose.name(), credential_id, target)
}

/// The session's current step-up record as the core sees it (`None` if there is none or it doesn't
/// parse). Used by `GET /v1/session` and [`check_and_consume`].
pub fn current(conn: &Connection, session_id: &SessionId) -> ApiResult<Option<StepUpRecord>> {
    let Some(row) = sessions::get(conn, session_id)? else {
        return Ok(None);
    };
    let (Some(at), Some(name)) = (row.stepup_at, row.stepup_purpose.as_deref()) else {
        return Ok(None);
    };
    let Some(purpose) = StepUpPurpose::from_name(name) else {
        return Ok(None);
    };
    let target = match (target_op(purpose), row.stepup_target.as_deref()) {
        (None, None) | (Some(OpCode::AccountPolicy | OpCode::SecurityKeyBegin), None) => {
            OpTarget::None
        }
        (Some(op), Some(t)) => match OpTarget::from_bytes(op, t) {
            Ok(t) => t,
            Err(_) => return Ok(None),
        },
        _ => return Ok(None),
    };
    Ok(Some(StepUpRecord {
        session_id: row.session_id,
        purpose,
        target,
        at_ms: as_core_ms(at),
    }))
}

/// JSON view of the live step-up for `GET /v1/session`: `{purpose, expires_at}` or `null`.
pub fn current_json(
    conn: &Connection,
    session_id: &SessionId,
    now: i64,
) -> ApiResult<serde_json::Value> {
    Ok(match current(conn, session_id)? {
        Some(r) => {
            let at = i64::try_from(r.at_ms).unwrap_or(0);
            let expires_at = at + crate::policy::runtime::stepup_validity_ms();
            if now > expires_at {
                serde_json::Value::Null
            } else {
                json!({ "purpose": r.purpose.name(), "expires_at": expires_at })
            }
        }
        None => serde_json::Value::Null,
    })
}

/// Checks the session's step-up against the operation (core `check_step_up`) and, if one was needed
/// and it covers the operation, **clears** it. Call inside the operation's transaction, so the record
/// is consumed exactly when the operation commits.
///
/// - `is_restore_commit`: `account/commit` with a kind 0x02 manifest.
/// - `skip_key_add`: the account is `needs_security_keys` (api.md §4.11: `key_add` is skipped then).
///
/// Returns the purpose consumed (`None` when the operation needs none). A missing, foreign, wrong,
/// mismatched or expired record → `403 stepup_required` with `details.purpose` = the needed purpose.
pub fn check_and_consume(
    conn: &Connection,
    session_id: &SessionId,
    op: &DeviceOpMessage,
    is_restore_commit: bool,
    skip_key_add: bool,
    now: i64,
) -> ApiResult<Option<StepUpPurpose>> {
    let Some(needed) = required_step_up(op, is_restore_commit) else {
        return Ok(None);
    };
    if skip_key_add && needed == StepUpPurpose::KeyAdd {
        return Ok(None);
    }
    let record = current(conn, session_id)?;
    // install-policy §3.3 option 15: the validity window (1–15 min), passed to the core's check
    // (IP-9 review core L7; it was a fixed 5 min there, adjusted around here before).
    let validity =
        u64::try_from(crate::policy::runtime::stepup_validity_ms()).unwrap_or(STEP_UP_MAX_AGE_MS);
    match check_step_up(
        record.as_ref(),
        session_id,
        op,
        is_restore_commit,
        as_core_ms(now),
        validity,
    ) {
        Ok(Some(p)) => {
            sessions::clear_stepup(conn, session_id)?;
            Ok(Some(p))
        }
        Ok(None) => Ok(None),
        Err(_) => Err(ApiError::stepup_required(needed.name())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn begin_targets() {
        let dev = vec![1u8; 16];
        assert_eq!(
            validate_begin("revoke", Some(dev.clone()), None)
                .unwrap()
                .target,
            Some(dev.clone())
        );
        assert!(validate_begin("revoke", None, None).is_err());
        assert!(validate_begin("revoke", Some(vec![1; 15]), None).is_err());
        assert!(validate_begin("policy", Some(dev.clone()), None).is_err());
        assert!(validate_begin("policy", None, Some(vec![1])).is_err());
        assert_eq!(validate_begin("policy", None, None).unwrap().target, None);
        let k = validate_begin("key_remove", None, Some(vec![9; 40])).unwrap();
        assert_eq!(k.target, Some(vec![9; 40]));
        assert_eq!(k.exclude_credential_id, Some(vec![9; 40]));
        assert!(validate_begin("key_remove", Some(vec![1]), Some(vec![2])).is_err());
        assert!(validate_begin("key_remove", None, None).is_err());
        assert!(validate_begin("nope", None, None).is_err());
        assert!(validate_begin("recover_cancel", Some(dev), None).is_ok());
        assert!(validate_begin("key_add", None, None).is_ok());
        assert!(validate_begin("key_add", Some(vec![3; 32]), None).is_ok());
        assert!(validate_begin("key_add", Some(vec![3; 31]), None).is_err());
    }
}
