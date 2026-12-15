//! `POST /v1/stepup/begin` (row 15, api.md §4.9, D42, TM-R17).

use axum::extract::State;
use pvault_core::device::StepUpPurpose;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::session::Authed;
use crate::auth::stepup::validate_begin;
use crate::db::sessions::SessionKind;
use crate::error::{ApiError, ApiResult};
use crate::http::encoding::{ApiJson, B64Bytes};
use crate::http::role::Role;
use crate::routes::signup_webauthn::ceremony;
use crate::state::AppState;
use crate::webauthn::RelyingParty;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BeginReq {
    purpose: String,
    target: Option<B64Bytes>,
    exclude_credential_id: Option<B64Bytes>,
}

/// `{purpose, target?, exclude_credential_id?}` → `{ceremony}` (a WebAuthn `get` whose
/// `allowCredentials` is the account's keys minus `exclude_credential_id`).
///
/// Order: session (any role) → role of the purpose (native: every purpose; extension and web:
/// `recover_cancel` only, §4.16, else `403 native_app_required`) → `validate_begin` (purpose name,
/// target required/absent and its length, `key_remove` target = excluded key) → `mp_change` and
/// `restore` need an `mp` session (§4.9 table; refused here so no YubiKey touch is wasted) → a
/// `stepup` ceremony row bound to this session, purpose and target. When the ceremony POST verifies
/// the assertion, the ceremony code records the step-up on the session
/// ([`crate::auth::stepup::record`]).
///
/// No idempotency layer: the response carries a WebAuthn challenge (§1.6 forbids storing one).
pub(super) async fn begin(
    State(s): State<AppState>,
    a: Authed,
    ApiJson(b): ApiJson<BeginReq>,
) -> ApiResult<ApiJson<Value>> {
    let purpose = StepUpPurpose::from_name(&b.purpose).ok_or_else(ApiError::bad_request)?;
    if a.role != Role::Native && purpose != StepUpPurpose::RecoverCancel {
        return Err(ApiError::native_app_required(a.role.as_str()));
    }
    // Keyless account (api.md §19.1 row 15): no keys to step up with.
    if crate::routes::keyless::is_keyless(&s, &a.0).await? {
        return Err(ApiError::keyless_account()
            .with_details(serde_json::json!({ "use": "delayed_action" })));
    }
    let v = validate_begin(
        &b.purpose,
        b.target.map(|t| t.0),
        b.exclude_credential_id.map(|e| e.0),
    )?;
    if matches!(
        v.purpose,
        StepUpPurpose::MpChange
            | StepUpPurpose::Restore
            | StepUpPurpose::DeviceKey
            | StepUpPurpose::ApprovalKey
    ) {
        a.require_kind(&[SessionKind::Mp])?;
    }
    // D74: a device replaces only its own key; refused here so no touch is wasted.
    if matches!(
        v.purpose,
        StepUpPurpose::DeviceKey | StepUpPurpose::ApprovalKey
    ) && v.target.as_deref() != Some(&a.device_id.as_bytes()[..])
    {
        return Err(ApiError::forbidden());
    }
    let now = s.now();
    let rng = s.rng.clone();
    let rp = RelyingParty::from_config(&s.config)?;
    let ctx = a.0.clone();
    let created =
        s.db.write(move |c| ceremony::begin_stepup(c, &rp, rng.as_ref(), now, &ctx, &v))
            .await?;
    Ok(ApiJson(json!({ "ceremony": created.to_json() })))
}
