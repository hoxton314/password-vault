//! `GET /v1/paste-devices` (api.md §18.5a; orchestrator 2026-11-23, D72 P6): the account's devices as
//! paste targets and sender names, for every client role. Only the non-revoked devices of the
//! caller's own account, and only `{device_id, name, platform}` each: no last-seen times, keys,
//! enrolment or revocation data, nodes. `GET /v1/devices` stays native-only (§4.16).

use axum::extract::State;
use serde_json::{Value, json};

use super::require_paste_session;
use crate::auth::session::Authed;
use crate::db::devices;
use crate::error::ApiResult;
use crate::http::encoding::ApiJson;
use crate::state::AppState;

/// `GET /v1/paste-devices` → `{devices: [{device_id, name, platform}]}`, oldest first.
pub async fn paste_devices(a: Authed, State(state): State<AppState>) -> ApiResult<ApiJson<Value>> {
    require_paste_session(&a)?;
    let account = a.account_id;
    let rows = state.db.read(move |c| devices::list(c, &account)).await?;
    let list: Vec<Value> = rows
        .iter()
        .filter(|d| !d.is_revoked())
        .map(|d| {
            json!({
                "device_id": d.device_id.to_b64url(),
                "name": d.name,
                "platform": d.platform.as_str(),
            })
        })
        .collect();
    Ok(ApiJson(json!({ "devices": list })))
}
