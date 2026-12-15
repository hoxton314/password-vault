//! `pvault-server`: the API server (api.md) on SQLite (data-model.md §5), behind the Tailscale gate
//! (api.md §1.1–§1.2a, research/tailscale-gate.md). It stores and serves ciphertext; every check the
//! spec gives the server that involves cryptography goes through `pvault-core`.
//!
//! # Layout
//!
//! Shared plumbing (owned by the server foundation; feature modules use it and don't edit it):
//!
//! - [`config`]: TOML config file + env overrides.
//! - [`state`]: [`AppState`], the one state every handler gets; [`clock`] and [`rng`] are injectable.
//! - [`error`]: [`ApiError`], the error model of api.md §1.7 (one type, stable codes).
//! - [`db`]: SQLite (WAL, STRICT, numbered one-way migrations) and typed access to the shared tables
//!   (accounts, devices, sessions, challenges, ceremonies, audit, events, push outbox, meta, …).
//! - [`blobs`]: the attachment blob directory (data-model §5.3), atomic writes.
//! - [`gate`]: gate 2 (api.md §1.2): `X-Pvault-Peer` → whois shim → policy + `clients.conf`.
//! - [`http`]: cross-cutting HTTP: JSON/base64url encoding, extractors, versioning, CSRF, client
//!   roles, idempotency, rate limits, access log.
//! - [`auth`]: challenges, sessions, device-login / device-op signatures, `AuthKey`, step-up.
//! - [`listen`]: the two unix-socket listeners and graceful shutdown.
//! - [`app`]: assembles the routers and middleware.
//!
//! Feature route modules, one directory each under [`routes`], register their own routes and keep
//! their own queries.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod app;
pub mod attest;
pub mod auth;
pub mod blobs;
pub mod clock;
pub mod config;
pub mod db;
pub mod error;
pub mod gate;
pub mod http;
pub mod jobs;
pub mod keyless;
pub mod listen;
pub mod pki;
pub mod policy;
pub mod rng;
pub mod routes;
pub mod state;
pub mod webauthn;

#[cfg(feature = "test-support")]
pub mod testing;

pub use error::{ApiError, ApiResult};
pub use state::AppState;

/// The server's version, sent as `Pvault-Server` and in `/v1/meta` (api.md §1.4).
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
