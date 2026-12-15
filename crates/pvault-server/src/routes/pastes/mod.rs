//! Feature: pastes (D72; api.md §18, data-model §18, §8 rows 46–57).
//!
//! | Row | Route | Handler |
//! |---|---|---|
//! | 46 | `GET /v1/paste-root` | [`root::get_root`] |
//! | 47 | `PUT /v1/paste-root` (`Idempotency-Key` required) | [`root::put_root`] |
//! | 48 | `POST /v1/pastes` (`Idempotency-Key` required, body ≤ 2 MiB) | `handlers::create` |
//! | 49 | `PUT /v1/pastes/{id}/parts/{n}` | `handlers::upload_part` |
//! | 50 | `POST /v1/pastes/{id}/complete` | `handlers::complete` |
//! | 51 | `GET /v1/pastes` | `handlers::list` |
//! | 52 | `GET /v1/pastes/{id}` | `handlers::get_one` |
//! | 53 | `POST /v1/pastes/{id}/take` | `handlers::take` |
//! | 54 | `GET /v1/pastes/{id}/blob` | `handlers::download` |
//! | 55 | `PATCH /v1/pastes/{id}` | `handlers::update` |
//! | 56 | `DELETE /v1/pastes/{id}` | `handlers::delete` |
//! | 57 | `GET /v1/ws` (WebSocket) | [`ws::upgrade`] |
//! | 58 | `GET /v1/paste-devices` | [`devices::paste_devices`] |
//!
//! **Access** (api.md §18.1): a session of kind `mp`, `unlock` or `web` on an `active` account, any
//! client role (N, E, V); `recovery` sessions and `needs_security_keys` accounts are refused by the
//! session extractor's route lists and again here. Pastes belong to the session's account; an unknown
//! id and another account's id both answer `404 not_found`.
//!
//! **Blobs** (`paste-blobs/`, [`crate::state::AppState::paste_blobs`]) follow the attachment rules
//! (api.md §6; the helpers in [`crate::routes::misc::attachments`] are shared). The background job
//! [`gc::gc`] (every 60 s) deletes expired, taken and stale uploads; [`gc::startup`] runs the same
//! pass before the server listens (so a restored backup never serves an expired paste).
//!
//! **Real time**: every change to the account's paste list bumps `accounts.paste_seq` and nudges the
//! account's sockets ([`hub`], [`ws`]).

pub mod devices;
pub mod gc;
mod handlers;
pub mod hub;
pub mod root;
pub mod store;
pub mod ws;

use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::handler::Handler;
use axum::middleware::from_fn;
use axum::routing::{get, post, put};
use rusqlite::Connection;
use serde_json::{Value, json};

use crate::auth::session::SessionCtx;
use crate::db::audit::{self, AuditEntry, Outcome};
use crate::db::sessions::SessionKind;
use crate::error::{ApiError, ApiResult};
use crate::http::idempotency::{optional, optional_checked, required};
use crate::http::limits::{BODY_ATTACHMENT_PART, BODY_DEFAULT, BODY_PASTE_CREATE};
use crate::http::role::AnyRole;
use crate::jobs::Job;
use crate::state::AppState;

/// This feature's routes (merged into the `server.sock` router behind the gate).
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/paste-root",
            get(root::get_root).put(
                root::put_root
                    .layer(DefaultBodyLimit::max(BODY_DEFAULT))
                    .layer(from_fn(required::<BODY_DEFAULT>)),
            ),
        )
        .route(
            "/v1/pastes",
            get(handlers::list).post(
                handlers::create
                    .layer(DefaultBodyLimit::max(BODY_PASTE_CREATE))
                    .layer(from_fn(required::<BODY_PASTE_CREATE>)),
            ),
        )
        .route(
            "/v1/pastes/{id}/parts/{n}",
            put(handlers::upload_part)
                .layer(DefaultBodyLimit::max(BODY_ATTACHMENT_PART))
                // As the attachment parts (audit run 1, C4): the session (incl. the recovery and
                // needs_security_keys route lists), role and throttle checks run before an 8 MiB
                // part is read, and the body counts against the server's body budget.
                .layer(from_fn(
                    optional_checked::<BODY_ATTACHMENT_PART, AnyRole, false>,
                )),
        )
        .route(
            "/v1/pastes/{id}/complete",
            post(handlers::complete).layer(from_fn(optional::<BODY_DEFAULT>)),
        )
        // No idempotency layer on take: its answer carries the record (up to 1 MiB + 1 KiB), more
        // than the idempotency store keeps; a second take answers 404 by design.
        .route("/v1/pastes/{id}/take", post(handlers::take))
        .route("/v1/pastes/{id}/blob", get(handlers::download))
        .route(
            "/v1/pastes/{id}",
            get(handlers::get_one)
                .patch(handlers::update.layer(from_fn(optional::<BODY_DEFAULT>)))
                .delete(handlers::delete.layer(from_fn(optional::<BODY_DEFAULT>))),
        )
        .route("/v1/paste-devices", get(devices::paste_devices))
        // install-policy §3.10 option 36: `403 feature_disabled` when paste is off on the server. The
        // WebSocket stays: it also carries the vault nudge (api.md §18.5).
        .route_layer(from_fn(crate::policy::require_paste))
        .route("/v1/ws", get(ws::upgrade))
}

/// This feature's background job: paste GC every 60 s (data-model §18.2).
pub fn jobs() -> Vec<Job> {
    vec![Job::new("paste-gc", Duration::from_secs(60), gc::gc)]
}

/// The access rule of api.md §18.1 on top of the session extractor: kind `mp`, `unlock` or `web`, and
/// an `active` account.
pub fn require_paste_session(ctx: &SessionCtx) -> ApiResult<()> {
    ctx.require_kind(&[SessionKind::Mp, SessionKind::Unlock, SessionKind::Web])?;
    ctx.require_active()
}

/// An `ok` audit row for the session (api.md §18.8).
pub(crate) fn audit_ok(
    c: &Connection,
    ctx: &SessionCtx,
    now: i64,
    event: &str,
    detail: Value,
) -> ApiResult<()> {
    audit::record(
        c,
        now,
        &AuditEntry::new(event, Outcome::Ok)
            .account(ctx.account_id)
            .device(ctx.device_id)
            .session(ctx.session_id)
            .node(&ctx.node)
            .detail(detail),
    )?;
    Ok(())
}

/// Deletes the part and final files of these pastes (after their rows are gone). Each failure is
/// logged and skipped; the GC sweep removes what is left.
pub(crate) async fn remove_files(state: &AppState, ids: Vec<[u8; 16]>) {
    if ids.is_empty() {
        return;
    }
    let blobs = state.paste_blobs.clone();
    let r = tokio::task::spawn_blocking(move || gc::remove_files(&blobs, &ids, None)).await;
    if r.is_err() {
        tracing::warn!("paste file removal task failed");
    }
}

/// `413 too_large` with `details.limit` (api.md §18.4).
pub(crate) fn too_large(limit: &'static str) -> ApiError {
    ApiError::too_large().with_details(json!({ "limit": limit }))
}

/// `400 bad_request` with `details.reason`.
pub(crate) fn bad(reason: &'static str) -> ApiError {
    ApiError::bad_request().with_details(json!({ "reason": reason }))
}
