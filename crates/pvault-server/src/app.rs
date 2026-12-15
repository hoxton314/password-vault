//! Router assembly (api.md §1.1: two routers, two listeners).
//!
//! `server.sock` ([`api_router`]), outermost first:
//! panic catcher → `AppState` in the request extensions → access log + `Pvault-Server` /
//! `Pvault-Request-Id` headers → **gate 2** → versioning (`Pvault-Client`, 426) → CSRF → default body
//! limit (1 MiB) → routes. The layers wrap every route and the fallback, so unknown paths are gated
//! too (an unlisted node gets 403, never 404).
//!
//! `health.sock` ([`health_router`]): panic catcher → state → access log → `/healthz`, `/readyz`.
//! Nothing else is mounted there (`/v1/meta` → 404).

use std::any::Any;

use axum::extract::DefaultBodyLimit;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Router};
use tower::ServiceBuilder;
use tower_http::catch_panic::CatchPanicLayer;

use crate::error::ApiError;
use crate::http::limits::BODY_DEFAULT;
use crate::jobs::Job;
use crate::state::AppState;

async fn not_found() -> Response {
    ApiError::not_found().into_response()
}

async fn method_not_allowed() -> Response {
    ApiError::method_not_allowed().into_response()
}

fn panic_response(_payload: Box<dyn Any + Send + 'static>) -> Response {
    // The payload may contain anything the panicking code formatted; it is not logged (api.md §1.9).
    tracing::error!("request handler panicked");
    ApiError::internal().into_response()
}

/// The `server.sock` router: every API route and the static files, behind the gate.
pub fn api_router(state: AppState) -> Router {
    api_router_with(state, Router::new())
}

/// [`api_router`] plus `extra` routes under the same middleware (tests of the shared plumbing).
pub fn api_router_with(state: AppState, extra: Router<AppState>) -> Router {
    crate::routes::api_routes()
        .merge(extra)
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(
            ServiceBuilder::new()
                .layer(CatchPanicLayer::custom(panic_response))
                .layer(Extension(state.clone()))
                .layer(axum::middleware::from_fn(crate::http::log::middleware))
                .layer(axum::middleware::from_fn(crate::gate::middleware))
                .layer(axum::middleware::from_fn(crate::http::version::middleware))
                .layer(axum::middleware::from_fn(crate::http::csrf::middleware))
                .layer(DefaultBodyLimit::max(BODY_DEFAULT)),
        )
        .with_state(state)
}

/// The `health.sock` router: `/healthz` and `/readyz` only.
pub fn health_router(state: AppState) -> Router {
    crate::routes::health::router()
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(
            ServiceBuilder::new()
                .layer(CatchPanicLayer::custom(panic_response))
                .layer(Extension(state.clone()))
                .layer(axum::middleware::from_fn(crate::http::log::middleware)),
        )
        .with_state(state)
}

/// Every background job: shared housekeeping plus each feature's.
pub fn all_jobs() -> Vec<Job> {
    let mut v = crate::jobs::shared_jobs();
    v.extend(crate::routes::feature_jobs());
    v
}
