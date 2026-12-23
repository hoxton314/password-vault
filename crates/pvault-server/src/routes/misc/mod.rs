//! Feature: attachments, HIBP proxy, audit log, static web app and apple-app-site-association (api.md §8 rows 36–43, plus the static files of §1.10 / §4.5a).
//!
//! Owned by the `misc` feature agent: routes are registered in [`router`], background jobs in
//! [`jobs`]; queries for this feature's own tables live in this directory. Shared plumbing (auth
//! extractors, DB access to shared tables, errors, limits) comes from the crate root modules.
//!
//! - [`attachments`]: rows 36–40 (upload in parts, complete, ranged download, abort) and their GC.
//! - [`hibp`]: row 41, the k-anonymity range proxy with its 7-day cache.
//! - [`audit`]: rows 42–43, audit log read and client events.
//! - [`backup`]: when the data was last backed up, and the alert when that is too long ago.
//! - [`push`]: the Pushover message templates and the `push_outbox` sender (OPEN-API-6).
//! - [`statics`]: `/`, `/assets/*`, `/ceremony`, `/bundle-manifest.json`,
//!   `/.well-known/apple-app-site-association`.
//! - [`outbound`]: the HTTPS client both outbound services use.

pub mod attachments;
pub mod audit;
pub mod backup;
pub mod hibp;
pub mod outbound;
pub mod push;
pub mod statics;

use std::time::Duration;

use axum::Router;

use crate::jobs::Job;
use crate::state::AppState;

/// This feature's routes (merged into the `server.sock` router behind the gate).
pub fn router() -> Router<AppState> {
    Router::new()
        .merge(attachments::router())
        .merge(hibp::router())
        .merge(audit::router())
        .merge(statics::router())
}

/// This feature's background jobs: attachment GC (10 min), HIBP cache pruning (1 h), the Pushover
/// sender (30 s), pruning of sent alerts (1 h), the audit chain check + 2-year retention (daily), and
/// the overdue-backup check (1 h).
pub fn jobs() -> Vec<Job> {
    vec![
        Job::new("attachment-gc", Duration::from_secs(600), attachments::gc),
        Job::new(
            "hibp-cache-prune",
            Duration::from_secs(3600),
            hibp::prune_cache,
        ),
        Job::new("pushover-send", Duration::from_secs(30), push::send_pending),
        Job::new(
            "pushover-prune",
            Duration::from_secs(3600),
            push::prune_sent,
        ),
        Job::new(
            "audit-maintenance",
            Duration::from_secs(86_400),
            audit::daily,
        ),
        backup::job(),
    ]
}
