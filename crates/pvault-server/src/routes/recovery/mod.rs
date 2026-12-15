//! Feature: recovery-kit reset with the 24 h cool-down (api.md §8 rows 29–31, §4.12; crypto §7.3,
//! §7.5; D18, D34; TM-R16).
//!
//! | Route | Auth | Role |
//! |---|---|---|
//! | `POST /v1/recover/start` (start, or claim with `recovery_id`) | gate + `RecoveryAuthKey` | native (declared `device.platform`) |
//! | `POST /v1/recover/finish` | `recovery` session + new `AuthKey` + device-login sig (purpose `recover`) | native |
//! | `POST /v1/recover/{id}/cancel` | `mp`/`unlock`/`web` session + device-op `0x0A` + step-up `recover_cancel` | any |
//!
//! State machine (`recoveries.state`): `pending` --(claim, `not_before ≤ now ≤ claim_until`)-->
//! `claimed` --(finish, `now ≤ claim_until`)--> `finished`; `pending`/`claimed` --> `cancelled`
//! (cancel), `superseded` (`recovery_gen` changed: kit regenerated / keys rotated, see
//! [`supersede_open`]), `expired` (`now > claim_until`). Every other transition is refused.
//!
//! Owned by the `recovery` feature agent. For other features: [`supersede_open`] (call it in the
//! kit-regeneration and key-rotation transactions) and [`sync_view`] (`account.recovery` of
//! `GET /v1/sync`).

mod handlers;
mod lifecycle;
mod store;

use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::post;

pub use lifecycle::{JobReport, fmt_utc, run_job, supersede_open, sync_view};
pub use store::{RecoveryRow, RecoveryState};

use crate::http::idempotency;
use crate::http::limits::BODY_DEFAULT;
use crate::jobs::Job;
use crate::state::AppState;

/// Cool-down from start to the earliest claim under Strict (D34: 24 h; `policy.recovery.cooldown`).
pub const COOL_DOWN_MS: i64 = 24 * 3600 * 1000;
/// Claim window after `not_before` under Strict (api.md §4.12: 72 h; `policy.recovery.claim_window`).
pub const CLAIM_WINDOW_MS: i64 = 72 * 3600 * 1000;
/// How often the recovery job runs.
pub const JOB_EVERY: Duration = Duration::from_secs(60);

/// This feature's routes (merged into the `server.sock` router behind the gate).
///
/// `start` and `finish` create sessions, so they never get the idempotency layer (api.md §1.6,
/// CR-14); `cancel` is a device-op endpoint, so it **requires** an `Idempotency-Key`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/recover/start", post(handlers::start))
        .route("/v1/recover/finish", post(handlers::finish))
        .route(
            "/v1/recover/{id}/cancel",
            post(handlers::cancel)
                .layer(DefaultBodyLimit::max(BODY_DEFAULT))
                .layer(axum::middleware::from_fn(
                    idempotency::required::<BODY_DEFAULT>,
                )),
        )
}

/// This feature's background jobs: expiry / supersession of open recoveries, the 1-h reminder before
/// `not_before`, and the 2-year purge of closed rows.
pub fn jobs() -> Vec<Job> {
    vec![Job::new(
        "recovery",
        JOB_EVERY,
        |state: AppState| async move {
            let now = state.now();
            match state.db.write(move |c| run_job(c, now)).await {
                Ok(r) if r != JobReport::default() => {
                    tracing::info!(
                        expired = r.expired,
                        superseded = r.superseded,
                        reminded = r.reminded,
                        purged = r.purged,
                        "recovery job"
                    );
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(code = e.code, "recovery job failed"),
            }
        },
    )]
}
