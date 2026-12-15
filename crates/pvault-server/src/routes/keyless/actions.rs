//! Rows 60–61: listing and cancelling delayed actions (api.md §19.2).

use axum::extract::{Query, State};
use axum::http::StatusCode;
use http::HeaderMap;
use serde::Deserialize;
use serde_json::Value;

use crate::auth::device_sig::{ActionCancelOp, DeviceOp};
use crate::auth::session::Authed;
use crate::db::actions as store;
use crate::error::{ApiError, ApiResult};
use crate::http::encoding::{ApiJson, WireKey32};
use crate::state::AppState;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ListQuery {
    open: Option<u8>,
}

/// Row 60: `GET /v1/actions[?open=1]`: the account's actions (newest first, at most 200). Every
/// role may read them (banners on the extension and web viewer are read-only, IP-8).
pub(super) async fn list(
    State(state): State<AppState>,
    a: Authed,
    Query(q): Query<ListQuery>,
) -> ApiResult<ApiJson<Value>> {
    let open = q.open == Some(1);
    let (aid, now, p) = (a.account_id, state.now(), state.config.policy.clone());
    let v = state
        .db
        .write(move |c| {
            crate::keyless::actions::settle_account(c, &aid, &p, now)?;
            store::list(c, &aid, open)?
                .iter()
                .map(|r| super::action_json(c, r))
                .collect::<ApiResult<Vec<_>>>()
        })
        .await?;
    Ok(ApiJson(Value::Array(v)))
}

/// Row 61 body: `{}` or `{auth_key}` (a device without an approval key confirms with the `MP`).
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct ConfirmBody {
    auth_key: Option<WireKey32>,
}

/// Row 61: `POST /v1/actions/{id}/cancel` (api.md §19.2 "Cancel"): session → native, hardware,
/// attested, not frozen → DO(0x0D) → approval signature or `AuthKey` → seniority and target rule →
/// open → `cancelled`. 204.
pub(super) async fn cancel(
    State(state): State<AppState>,
    a: Authed,
    headers: HeaderMap,
    op: DeviceOp<ActionCancelOp, ConfirmBody>,
) -> ApiResult<StatusCode> {
    let ctx = a.0.clone();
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
    let id = action_id(&op.msg)?;
    let p = state.config.policy.clone();
    let checked_pk = facts.approval_pk;
    state
        .db
        .write(move |c| {
            // Re-check in the write transaction what can change between the read above and here
            // (orchestrator, D89 round 2): a revoke applied by the settle, a senior revoke started
            // meanwhile (frozen), attestation, and the approval key the signature was checked with.
            crate::keyless::recheck_approver(c, &ctx, &p, checked_pk.as_deref(), now)?;
            crate::keyless::actions::cancel(c, &ctx, &id, now).map(drop)
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn action_id(msg: &pvault_core::device::DeviceOpMessage) -> ApiResult<[u8; 16]> {
    match msg.target() {
        pvault_core::device::OpTarget::Action(id) => Ok(*id.as_bytes()),
        _ => Err(ApiError::bad_request()),
    }
}
