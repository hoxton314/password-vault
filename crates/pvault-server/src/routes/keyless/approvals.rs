//! Rows 62–65: device approvals (api.md §19.3, crypto §26.4).

use axum::extract::State;
use axum::http::StatusCode;
use http::HeaderMap;
use pvault_core::encoding::decode_b64url_array;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::device_sig::{
    ApprovalApproveOp, ApprovalDenyOp, DeviceOp, record_session_devsig_failure,
};
use crate::auth::session::{Authed, SessionCtx};
use crate::db::approvals as store;
use crate::error::{ApiError, ApiResult};
use crate::http::encoding::{ApiJson, ApiPath, WireKey32};
use crate::state::AppState;

/// Row 62: `GET /v1/approvals`: the waiting approvals (never their codes), for approver devices
/// (native, hardware, attested; a frozen device may still look).
pub(super) async fn list(State(state): State<AppState>, a: Authed) -> ApiResult<ApiJson<Value>> {
    let ctx = a.0.clone();
    let now = state.now();
    let v = state
        .db
        .read(move |c| {
            if ctx.role != crate::http::role::Role::Native {
                return Err(ApiError::native_app_required(ctx.role.as_str()));
            }
            if ctx.sign_alg != pvault_core::device::SignAlg::P256 {
                return Err(ApiError::hardware_key_required());
            }
            store::waiting(c, &ctx.account_id, now)?
                .iter()
                .map(|r| crate::keyless::approvals::approver_json(c, r, &ctx.node, now))
                .collect::<ApiResult<Vec<_>>>()
        })
        .await?;
    Ok(ApiJson(Value::Array(v)))
}

/// Row 63 body: `{code}`, plus `auth_key` without an approval signature.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ApproveBody {
    code: String,
    auth_key: Option<WireKey32>,
}

fn approval_id(msg: &pvault_core::device::DeviceOpMessage) -> ApiResult<[u8; 16]> {
    match msg.target() {
        pvault_core::device::OpTarget::Approval(id) => Ok(*id.as_bytes()),
        _ => Err(ApiError::bad_request()),
    }
}

/// Row 63: `POST /v1/approvals/{id}/approve {code}` (api.md §19.3 "Approve"). 204.
pub(super) async fn approve(
    State(state): State<AppState>,
    a: Authed,
    headers: HeaderMap,
    op: DeviceOp<ApprovalApproveOp, ApproveBody>,
) -> ApiResult<StatusCode> {
    let ctx: SessionCtx = a.0.clone();
    let now = state.now();
    let c2 = ctx.clone();
    let facts = state
        .db
        .read(move |c| crate::keyless::require_approver(c, &c2, now))
        .await?;
    let used_sig = super::approval_signature(
        &headers,
        &op.msg,
        &op.raw,
        facts.approval_pk.as_deref(),
        op.body.auth_key.is_some(),
    )?;
    if !used_sig {
        let key = op
            .body
            .auth_key
            .ok_or_else(ApiError::approval_required)?
            .into_auth_key();
        crate::routes::sync::account::check_auth_key(&state, &ctx, &key).await?;
    }
    let id = approval_id(&op.msg)?;
    let code = op.body.code;
    let p = state.config.policy.clone();
    let checked_pk = facts.approval_pk;
    let out = state
        .db
        .write_always(move |c| {
            // IP-9 review L1 (D94): what can change between the read above and here is re-checked in
            // the write, as cancel does: a revoke applied by the settle, a senior revoke started
            // meanwhile (frozen), attestation, and the approval key the signature was checked with.
            crate::keyless::recheck_approver(c, &ctx, &p, checked_pk.as_deref(), now)?;
            match crate::keyless::approvals::approve(c, &ctx, &p, &id, &code, now)? {
                Ok(_) => Ok(Ok(())),
                Err(e) => {
                    // A wrong code counts on the approving session as a device-op failure (§1.8).
                    record_session_devsig_failure(c, &ctx.session_id, now)?;
                    Ok(Err(e))
                }
            }
        })
        .await?;
    out?;
    Ok(StatusCode::NO_CONTENT)
}

/// Row 64: `POST /v1/approvals/{id}/deny`: no factor beyond the session (a click may deny). 204.
pub(super) async fn deny(
    State(state): State<AppState>,
    a: Authed,
    op: DeviceOp<ApprovalDenyOp, crate::http::encoding::NoBody>,
) -> ApiResult<StatusCode> {
    let ctx = a.0.clone();
    let now = state.now();
    let id = approval_id(&op.msg)?;
    state
        .db
        .write(move |c| {
            crate::keyless::require_approver(c, &ctx, now)?;
            crate::keyless::approvals::deny(c, &ctx, &id, now)
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Row 65: `GET /v1/approvals/{id}/state` with header `Pvault-Approval-Challenge`: gate only; the
/// requesting device polls it. Anything that doesn't match answers 404 (no oracle).
pub(super) async fn state(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<pvault_core::encoding::ApprovalId>,
    headers: HeaderMap,
) -> ApiResult<ApiJson<Value>> {
    let ch = headers
        .get(super::APPROVAL_CHALLENGE_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| decode_b64url_array::<32>(s).ok())
        .ok_or_else(ApiError::not_found)?;
    let now = state.now();
    let id = *id.as_bytes();
    let row = state.db.read(move |c| store::get(c, &id)).await?;
    let Some(r) = row.filter(|r| subtle::ConstantTimeEq::ct_eq(&r.challenge[..], &ch[..]).into())
    else {
        return Err(ApiError::not_found());
    };
    let s = if (r.state == "waiting" || r.state == "approved") && now >= r.expires_at {
        "expired"
    } else {
        r.state.as_str()
    };
    Ok(ApiJson(json!({ "state": s })))
}
