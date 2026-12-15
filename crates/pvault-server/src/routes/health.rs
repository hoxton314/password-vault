//! The health router (api.md §7.4), served **only** on `health.sock`: exactly `GET /healthz` and
//! `GET /readyz`, no gate, no auth, no account data. The API router is never mounted there.

use std::net::IpAddr;

use axum::Router;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::StatusCode;
use serde_json::json;

use crate::http::encoding::json_response;
use crate::state::AppState;

/// `/healthz` + `/readyz`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
}

async fn healthz() -> Response {
    json_response(StatusCode::OK, &json!({ "status": "ok" }))
}

/// `/readyz`: 200 when the DB is writable (`BEGIN IMMEDIATE; ROLLBACK`), the blob dir is writable,
/// ≥ `min_free_bytes` (1 GiB) are free, and the shim answers for the server's own tailnet IP with
/// `self: true` within the whois timeout. Else 503 `{failing: [...]}`.
async fn readyz(State(state): State<AppState>) -> Response {
    let mut failing: Vec<&'static str> = Vec::new();

    let db_ok = state
        .db
        .read(|c| {
            c.execute_batch("BEGIN IMMEDIATE; ROLLBACK;")?;
            Ok(())
        })
        .await
        .is_ok();
    if !db_ok {
        failing.push("db");
    }

    let blobs = state.blobs.clone();
    let min_free = state.config.server.min_free_bytes;
    let (blobs_ok, disk_ok) = tokio::task::spawn_blocking(move || {
        (
            blobs.check_writable().is_ok(),
            blobs.free_bytes().is_ok_and(|f| f >= min_free),
        )
    })
    .await
    .unwrap_or((false, false));
    if !blobs_ok {
        failing.push("blobs");
    }
    if !disk_ok {
        failing.push("disk");
    }

    // api.md §21.1: gate `none` has no whois check.
    if state.gate.is_tailscale() {
        let w = &state.config.whois;
        let self_ip: IpAddr = w.self_ip;
        let timeout = std::time::Duration::from_millis(w.timeout_ms);
        let shim_ok = matches!(
            tokio::time::timeout(timeout, state.gate.source().whois(self_ip)).await,
            Ok(Ok(r)) if r.is_self
        );
        if !shim_ok {
            failing.push("shim");
        }
    }

    if failing.is_empty() {
        json_response(StatusCode::OK, &json!({ "status": "ok" }))
    } else {
        json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "failing": failing }),
        )
        .into_response()
    }
}
