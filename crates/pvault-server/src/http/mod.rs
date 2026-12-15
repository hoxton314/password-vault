//! Cross-cutting HTTP plumbing of api.md §1: encoding (§1.3), versioning (§1.4), CSRF (§1.5),
//! idempotency (§1.6), rate limits (§1.8), access log (§1.9), client roles (§4.16) and the size limits
//! (§1.3, data-model §5.4).

pub mod csrf;
pub mod encoding;
pub mod idempotency;
pub mod limits;
pub mod log;
pub mod ratelimit;
pub mod role;
pub mod version;
