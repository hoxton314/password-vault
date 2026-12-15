//! Routes. [`meta`] and [`health`] belong to the server foundation; each feature has its own
//! directory with a `mod.rs` exposing `router()` and `jobs()`:
//!
//! | Module | api.md §8 rows |
//! |---|---|
//! | [`signup_webauthn`] | 2–5, 10–11, 19–23 |
//! | [`auth`] | 6–9, 12–18 |
//! | [`sync`] | 24–28, 32–35 |
//! | [`recovery`] | 29–31 |
//! | [`misc`] | 36–43, static files, AASA |
//! | [`pastes`] | 46–57 (D72) |
//!
//! Every API route is behind gate 2 and the shared middleware ([`crate::app`]); feature routers only
//! add routes (with per-route body limits and idempotency layers where the spec asks for them).

pub mod auth;
pub mod health;
pub mod keyless;
pub mod meta;
pub mod misc;
pub mod pastes;
pub mod recovery;
pub mod signup_webauthn;
pub mod sync;

use axum::Router;

use crate::jobs::Job;
use crate::state::AppState;

/// Every API route on `server.sock` (row 1 and the feature routers).
pub fn api_routes() -> Router<AppState> {
    Router::new()
        .merge(meta::router())
        .merge(signup_webauthn::router())
        .merge(auth::router())
        .merge(sync::router())
        .merge(recovery::router())
        .merge(misc::router())
        .merge(pastes::router())
        .merge(keyless::router())
}

/// Every feature's background jobs.
pub fn feature_jobs() -> Vec<Job> {
    let mut v = Vec::new();
    v.extend(signup_webauthn::jobs());
    v.extend(auth::jobs());
    v.extend(sync::jobs());
    v.extend(recovery::jobs());
    v.extend(misc::jobs());
    v.extend(pastes::jobs());
    v.extend(keyless::jobs());
    v
}
