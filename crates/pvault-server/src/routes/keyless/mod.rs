//! Keyless mode's own endpoints (api.md §19.2–§19.3, rows 60–69) and the helpers the keyless
//! branches of existing endpoints share (confirmation by approval signature or `AuthKey`, the 202
//! answer, the lazy settling).
//!
//! | Row | Route | Handler |
//! |---|---|---|
//! | 60 | `GET /v1/actions` | `actions::list` |
//! | 61 | `POST /v1/actions/{id}/cancel` | `actions::cancel` |
//! | 62 | `GET /v1/approvals` | `approvals::list` |
//! | 63 | `POST /v1/approvals/{id}/approve` | `approvals::approve` |
//! | 64 | `POST /v1/approvals/{id}/deny` | `approvals::deny` |
//! | 65 | `GET /v1/approvals/{id}/state` | `approvals::state` |
//! | 66 | `POST /v1/devices/{id}/approval-key` | `devices::approval_key` |
//! | 67 | `POST /v1/account/reanchor` | `devices::reanchor` |
//! | 68 | `POST /v1/attestation/tpm/begin` | `attest::tpm_begin` |
//! | 69 | `POST /v1/devices/{id}/attest` | `devices::attest` |
//! | 71 | `POST /v1/attestation/challenge` | `attest::challenge` |

pub mod actions;
pub mod approvals;
pub mod attest;
pub mod devices;

use std::time::Duration;

use axum::Router;
use axum::handler::Handler;
use axum::http::StatusCode;
use axum::middleware::from_fn;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http::HeaderMap;
use pvault_core::device::{DeviceApprovalMessage, DeviceOpMessage};
use pvault_core::encoding::decode_b64url_array;
use serde_json::{Value, json};

use crate::auth::session::SessionCtx;
use crate::error::{ApiError, ApiResult};
use crate::http::idempotency;
use crate::http::limits::BODY_DEFAULT;
use crate::jobs::Job;
use crate::state::AppState;

/// `Pvault-Approval-Sig` (api.md §19.1).
pub const APPROVAL_SIG_HEADER: &str = "pvault-approval-sig";
/// `Pvault-Approval-Challenge` (api.md §19.3 row 65).
pub const APPROVAL_CHALLENGE_HEADER: &str = "pvault-approval-challenge";

/// The routes.
pub fn router() -> Router<AppState> {
    let idem = || from_fn(idempotency::required::<BODY_DEFAULT>);
    Router::new()
        .route("/v1/actions", get(actions::list))
        .route(
            "/v1/actions/{id}/cancel",
            post(actions::cancel.layer(idem())),
        )
        .route("/v1/approvals", get(approvals::list))
        .route(
            "/v1/approvals/{id}/approve",
            post(approvals::approve.layer(idem())),
        )
        .route(
            "/v1/approvals/{id}/deny",
            post(approvals::deny.layer(idem())),
        )
        .route("/v1/approvals/{id}/state", get(approvals::state))
        .route(
            "/v1/devices/{id}/approval-key",
            post(devices::approval_key.layer(idem())),
        )
        .route(
            "/v1/devices/{id}/attest",
            post(devices::attest.layer(idem())),
        )
        .route(
            "/v1/account/reanchor",
            post(devices::reanchor.layer(idem())),
        )
        .route("/v1/attestation/tpm/begin", post(attest::tpm_begin))
        .route("/v1/attestation/challenge", post(attest::challenge))
}

/// The 60 s job (crypto §26.3: auto kinds, ready / expired transitions, reminders), approval and
/// attestation-session housekeeping, and the Android status list refresh.
pub fn jobs() -> Vec<Job> {
    vec![
        Job::new(
            "keyless-actions",
            Duration::from_secs(60),
            |state: AppState| async move {
                let p = state.config.policy.clone();
                let now = state.now();
                if let Err(e) = state
                    .db
                    .write(move |c| {
                        crate::keyless::actions::settle_all(c, &p, now)?;
                        crate::db::approvals::housekeeping(c, now)?;
                        crate::attest::housekeeping(c, now)
                    })
                    .await
                {
                    tracing::warn!(code = e.code, "keyless job failed");
                }
            },
        ),
        Job::new(
            "android-status",
            Duration::from_secs(3600),
            crate::attest::android_status::job,
        ),
    ]
}

/// "approval signature or AK" (api.md §19.1): a `Pvault-Approval-Sig` over the `device-approval`
/// message of the same op challenge, target and body, under the device's registered approval key;
/// `auth_key` in the body (checked by the caller with its `AuthKey` limits) only on a device **without**
/// an approval key (crypto §26.3.2, §26.4; review 2026-11-26: otherwise a keylogged `MP` would skip
/// the approval key's PIN / biometric). Returns whether the approval signature was used.
pub fn approval_signature(
    headers: &HeaderMap,
    msg: &DeviceOpMessage,
    raw_body: &[u8],
    approval_pk: Option<&[u8]>,
    body_has_auth_key: bool,
) -> ApiResult<bool> {
    let Some(v) = headers.get(APPROVAL_SIG_HEADER) else {
        return if body_has_auth_key && approval_pk.is_none() {
            Ok(false)
        } else {
            Err(ApiError::approval_required())
        };
    };
    let sig = v
        .to_str()
        .ok()
        .and_then(|s| decode_b64url_array::<64>(s).ok())
        .ok_or_else(ApiError::bad_request)?;
    let pk = approval_pk.ok_or_else(ApiError::approval_required)?;
    let m = DeviceApprovalMessage::new(
        msg.op_code(),
        *msg.challenge(),
        msg.account_id(),
        msg.device_id(),
        msg.target().clone(),
        raw_body,
    )
    .map_err(|_| ApiError::bad_request())?;
    let pk = pvault_core::device::P256PublicKey::from_sec1_uncompressed(pk)
        .map_err(|_| ApiError::internal())?;
    m.verify(&pk, &sig)
        .map_err(|_| ApiError::signature_invalid())?;
    Ok(true)
}

/// `202 {action}` (api.md §19.1 "Responses").
pub fn started(action: Value) -> Response {
    (
        StatusCode::ACCEPTED,
        crate::http::encoding::ApiJson(json!({ "action": action })),
    )
        .into_response()
}

/// The `started_by` object of an action (api.md §19.2).
pub fn started_by(
    c: &rusqlite::Connection,
    device: &pvault_core::encoding::DeviceId,
) -> ApiResult<Value> {
    Ok(match crate::db::devices::get(c, device)? {
        Some(d) => {
            json!({ "device_id": device.to_b64url(), "name": d.name, "platform": d.platform.as_str() })
        }
        None => json!({ "device_id": device.to_b64url(), "name": null, "platform": null }),
    })
}

/// An action's wire object.
pub fn action_json(
    c: &rusqlite::Connection,
    a: &crate::db::actions::ActionRow,
) -> ApiResult<Value> {
    Ok(crate::db::actions::to_json(
        a,
        started_by(c, &a.started_by_device)?,
        a.claim_until.is_some(),
    ))
}

/// Whether `ctx`'s account is keyless now (settling first).
pub async fn is_keyless(state: &AppState, ctx: &SessionCtx) -> ApiResult<bool> {
    let p = state.config.policy.clone();
    let (aid, now) = (ctx.account_id, state.now());
    state
        .db
        .write(move |c| crate::keyless::actions::keyless_now(c, &aid, &p, now))
        .await
}
