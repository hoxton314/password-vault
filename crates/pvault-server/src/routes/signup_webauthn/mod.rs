//! Feature: sign-up and WebAuthn ceremonies, enrolment, security keys (api.md §8 rows 2–5, 10–11,
//! 19–23).
//!
//! | Row | Route | Module |
//! |---|---|---|
//! | 2, 3 | `POST /v1/signup/begin`, `POST /v1/signup/finish` | [`signup`] |
//! | 4, 5 | `GET`/`POST /v1/ceremonies/{id}` | [`ceremony`] |
//! | 10, 11 | `POST /v1/enrol/begin`, `POST /v1/enrol/finish` | [`enrol`] |
//! | 19–23 | `/v1/security-keys…` | [`keys`] |
//!
//! The WebAuthn relying party itself (policy, origins, AAGUID allowlist) is [`crate::webauthn`].
//! Other features create ceremonies through [`ceremony::begin_stepup`] (step-up, row 15) and
//! [`ceremony::begin_web_login`] (web login, row 7), and consume them with
//! [`ceremony::take_satisfied`].
//!
//! Idempotency (api.md §1.6): the device-op routes (security-keys begin, finish, delete) require an
//! `Idempotency-Key`; PATCH may carry one; the session-creating `signup/finish` and `enrol/finish`
//! never cache (CR-14); the session-less begin routes and the ceremony routes have no account to scope
//! a key to, so they rely on their single-use challenges and ceremonies instead.

pub mod ceremony;
pub mod enrol;
pub mod keys;
pub mod signup;
pub mod store;
pub mod wire;

use axum::Router;
use axum::middleware::from_fn;
use axum::routing::{delete, get, patch, post};

use crate::http::idempotency;
use crate::http::limits::BODY_DEFAULT;
use crate::jobs::Job;
use crate::state::AppState;

/// This feature's routes (merged into the `server.sock` router behind the gate).
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/signup/begin", post(signup::signup_begin))
        .route("/v1/signup/finish", post(signup::signup_finish))
        .route(
            "/v1/ceremonies/{id}",
            get(ceremony::get_ceremony).post(ceremony::post_ceremony),
        )
        .route("/v1/enrol/begin", post(enrol::enrol_begin))
        .route("/v1/enrol/finish", post(enrol::enrol_finish))
        .route("/v1/security-keys", get(keys::list_keys))
        .route(
            "/v1/security-keys/begin",
            post(keys::key_begin).layer(from_fn(idempotency::required::<BODY_DEFAULT>)),
        )
        .route(
            "/v1/security-keys/finish",
            post(keys::key_finish).layer(from_fn(idempotency::required::<BODY_DEFAULT>)),
        )
        .route(
            "/v1/security-keys/{cred}",
            patch(keys::key_patch)
                .layer(from_fn(idempotency::optional::<BODY_DEFAULT>))
                .merge(
                    delete(keys::key_delete).layer(from_fn(idempotency::required::<BODY_DEFAULT>)),
                ),
        )
}

/// This feature's background jobs: none. Expired `signups` and `ceremonies` rows are removed by the
/// shared housekeeping job ([`crate::jobs::shared_jobs`]).
pub fn jobs() -> Vec<Job> {
    // api.md §20.2: the FIDO metadata refresh (hourly tick; it downloads only every `mds_refresh`).
    vec![Job::new(
        "mds-refresh",
        std::time::Duration::from_secs(3600),
        crate::webauthn::mds::service::job,
    )]
}
