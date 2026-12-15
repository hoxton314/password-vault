//! Feature: pre-login, challenges, login, quick unlock, sessions, step-up begin, devices (api.md §8 rows 6–9, 12–18).
//!
//! Owned by the `auth` feature agent: routes are registered in [`router`], background jobs in
//! [`jobs`]; queries for this feature's own tables live in this directory. Shared plumbing (auth
//! extractors, DB access to shared tables, errors, limits) comes from the crate root modules.
//!
//! | Row | Route | Handler |
//! |---|---|---|
//! | 6 | `POST /v1/prelogin` | `prelogin::prelogin` |
//! | 7 | `POST /v1/auth/challenge` | `prelogin::auth_challenge` |
//! | 8 | `POST /v1/auth/login` | `login::login` |
//! | 9 | `POST /v1/auth/unlock` | `login::unlock` |
//! | 12 | `GET /v1/session` | `session::get_session` |
//! | 13 | `POST /v1/session/refresh` | `session::refresh` |
//! | 14 | `POST /v1/session/end` | `session::end` |
//! | 15 | `POST /v1/stepup/begin` | `stepup::begin` |
//! | 16 | `GET /v1/devices` | `devices::list` |
//! | 17 | `PATCH /v1/devices/{id}` | `devices::rename` |
//! | 18 | `POST /v1/devices/{id}/revoke` | `devices::revoke` |
//! | 59 | `POST /v1/devices/{id}/key` (D74) | `devices::change_key` |
//!
//! Idempotency (api.md §1.6): none on the session-creating routes (login, unlock, refresh) nor on
//! routes whose response carries a challenge (`auth/challenge`, `stepup/begin`); optional on the
//! rename; required on the revoke (device-op). The web-login and step-up ceremonies are rows of the
//! shared `ceremonies` table, created, started and satisfied by the `signup_webauthn` feature
//! ([`crate::routes::signup_webauthn::ceremony`]: `begin_web_login`, `begin_stepup`, `take_satisfied`).

pub mod devices;
mod login;
mod prelogin;
mod session;
mod stepup;

use axum::Router;
use axum::middleware::from_fn;
use axum::routing::{get, patch, post};

use crate::http::idempotency;
use crate::http::limits::BODY_DEFAULT;
use crate::jobs::Job;
use crate::state::AppState;

pub use devices::{DEVICE_NAME_MAX_CHARS, REVOKE_REASON_MAX_CHARS};

/// This feature's routes (merged into the `server.sock` router behind the gate).
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/prelogin", post(prelogin::prelogin))
        .route("/v1/auth/challenge", post(prelogin::auth_challenge))
        .route("/v1/auth/login", post(login::login))
        .route("/v1/auth/unlock", post(login::unlock))
        .route("/v1/session", get(session::get_session))
        .route("/v1/session/refresh", post(session::refresh))
        .route("/v1/session/end", post(session::end))
        .route("/v1/stepup/begin", post(stepup::begin))
        .route("/v1/devices", get(devices::list))
        .route(
            "/v1/devices/{id}",
            patch(devices::rename).layer(from_fn(idempotency::optional::<BODY_DEFAULT>)),
        )
        .route(
            "/v1/devices/{id}/revoke",
            post(devices::revoke).layer(from_fn(idempotency::required::<BODY_DEFAULT>)),
        )
        .route(
            "/v1/devices/{id}/key",
            post(devices::change_key).layer(from_fn(idempotency::required::<BODY_DEFAULT>)),
        )
}

/// This feature's background jobs (none: expired challenges and ceremonies are the foundation's
/// housekeeping job).
pub fn jobs() -> Vec<Job> {
    Vec::new()
}
