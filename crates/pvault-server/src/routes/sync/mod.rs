//! Feature: account operations, sync reads and commits (api.md §8 rows 24–28, 32–35).
//!
//! | Row | Route | Handler |
//! |---|---|---|
//! | 24 | `POST /v1/account/password` | [`account::password`] |
//! | 25 | `POST /v1/account/recovery-kit` | [`account::recovery_kit`] |
//! | 26 | `POST /v1/account/policy` | [`account::policy`] |
//! | 27 | `POST /v1/account/commit` | [`commit::account_commit`] |
//! | 28 | `POST /v1/account/rotate-keys` | [`commit::rotate_keys`] |
//! | 32 | `GET /v1/sync` | [`read::sync`] |
//! | 33 | `GET /v1/vaults/{vault_id}/items` | [`read::items`] |
//! | 34 | `GET /v1/vaults/{vault_id}/manifests` | [`read::vault_manifests`] |
//! | 35 | `POST /v1/vaults/{vault_id}/commit` | [`commit::vault_commit`] |
//!
//! Every write route requires an `Idempotency-Key` (api.md §1.6: commits and device-op endpoints).
//! Manifest checks go through `pvault-core` ([`verify`]); background jobs: [`retention`] (daily) and
//! the `restore_pending` reaction ([`restore`], every minute; `main.rs` also runs it before listening).

pub mod account;
pub mod commit;
mod common;
pub mod read;
pub mod restore;
pub mod retention;
pub mod store;
pub mod vault_write;
pub mod verify;
pub mod wire;

use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware::from_fn;
use axum::routing::{get, post};

use crate::http::idempotency;
use crate::http::limits::{BODY_COMMIT, BODY_DEFAULT, BODY_ROTATE_KEYS};
use crate::http::role::{NativeOnly, NativeOrExtension};
use crate::jobs::Job;
use crate::state::AppState;

/// This feature's routes (merged into the `server.sock` router behind the gate).
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/account/password",
            post(account::password).layer(from_fn(idempotency::required::<BODY_DEFAULT>)),
        )
        .route(
            "/v1/account/recovery-kit",
            post(account::recovery_kit).layer(from_fn(idempotency::required::<BODY_DEFAULT>)),
        )
        .route(
            "/v1/account/policy",
            post(account::policy).layer(from_fn(idempotency::required::<BODY_DEFAULT>)),
        )
        .route(
            "/v1/account/commit",
            post(commit::account_commit)
                .layer(DefaultBodyLimit::max(BODY_COMMIT))
                .layer(from_fn(
                    idempotency::required_checked::<BODY_COMMIT, NativeOnly, true>,
                )),
        )
        .route(
            "/v1/account/rotate-keys",
            post(commit::rotate_keys)
                .layer(DefaultBodyLimit::max(BODY_ROTATE_KEYS))
                .layer(from_fn(
                    idempotency::required_checked::<BODY_ROTATE_KEYS, NativeOnly, true>,
                )),
        )
        .route("/v1/sync", get(read::sync))
        .route("/v1/vaults/{vault_id}/items", get(read::items))
        .route(
            "/v1/vaults/{vault_id}/manifests",
            get(read::vault_manifests),
        )
        .route(
            "/v1/vaults/{vault_id}/commit",
            post(commit::vault_commit)
                .layer(DefaultBodyLimit::max(BODY_COMMIT))
                .layer(from_fn(
                    idempotency::required_checked::<BODY_COMMIT, NativeOrExtension, false>,
                )),
        )
}

/// This feature's background jobs: the daily retention pass ([`retention::run`]) and the
/// `restore_pending` reaction ([`restore::on_restore_pending`], every minute; a no-op once handled).
pub fn jobs() -> Vec<Job> {
    vec![
        Job::new(
            "sync-retention",
            Duration::from_secs(24 * 3600),
            |state: AppState| async move {
                let now = state.now();
                match state.db.write(move |c| retention::run(c, now)).await {
                    Ok(r) => tracing::info!(
                        manifests = r.manifests,
                        tombstones = r.tombstones,
                        no_checkpoint = r.no_checkpoint,
                        "sync retention"
                    ),
                    Err(e) => tracing::warn!(code = e.code, "sync retention failed"),
                }
            },
        ),
        Job::new(
            "restore-pending",
            Duration::from_secs(60),
            |state: AppState| async move {
                let now = state.now();
                if let Err(e) = state
                    .db
                    .write(move |c| restore::on_restore_pending(c, now))
                    .await
                {
                    tracing::warn!(code = e.code, "restore_pending reaction failed");
                }
            },
        ),
    ]
}
