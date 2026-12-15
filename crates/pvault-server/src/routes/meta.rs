//! `GET /v1/meta` (api.md §7.3, row 1): gate only, no session, never 426 (it is how a client learns
//! `min_client`).

use axum::Router;
use axum::extract::State;
use axum::routing::get;
use serde_json::{Map, Value, json};

use crate::error::ApiResult;
use crate::http::encoding::ApiJson;
use crate::http::limits::meta_limits;
use crate::state::AppState;

/// The route.
pub fn router() -> Router<AppState> {
    Router::new().route("/v1/meta", get(meta))
}

async fn meta(State(state): State<AppState>) -> ApiResult<ApiJson<Value>> {
    let (signup_open, restore_pending) = state
        .db
        .read(|c| {
            Ok((
                crate::db::meta::signup_open(c)?,
                crate::db::meta::restore_pending(c)?,
            ))
        })
        .await?;
    let min_client: Map<String, Value> = state
        .config
        .min_client_versions()
        .into_iter()
        .map(|(p, v)| (p.as_str().to_owned(), Value::String(v.to_string())))
        .collect();
    Ok(ApiJson(json!({
        "server_version": crate::SERVER_VERSION,
        "api_versions": [1],
        "min_client": min_client,
        "rp_id": state.config.server.rp_id,
        "signup_open": signup_open,
        "restore_pending": restore_pending,
        "server_time": state.now(),
        "limits": meta_limits(),
        "paste_max_file_bytes": state.config.paste.max_file_bytes,
        // install-policy option 30 (D90 (2)): the longest paste lifetime in seconds; null = `never`,
        // the only cap under which a client offers a paste that never expires.
        "paste_max_lifetime_s": state.config.policy.paste_max_lifetime_s,
        // install-policy.md §4: the server part of the install policy (unsigned; display only, or
        // applied by clients where stricter). Per-account flags are in GET /v1/session only.
        "policy": state.config.policy.meta(),
        // api.md §20.4: the FIDO metadata in use (all null / false without any).
        "mds": crate::webauthn::mds::meta_status(state.now()),
    })))
}
