//! Size limits (api.md §1.3, data-model §5.4). Routes with a larger body than the default set
//! `axum::extract::DefaultBodyLimit::max(<one of these>)` on their own `MethodRouter`, and use the
//! same constant as the `LIMIT` of [`crate::http::idempotency::required`].

/// Default request body: 1 MiB.
pub const BODY_DEFAULT: usize = 1 << 20;
/// Commits (`vaults/{v}/commit`, `account/commit`): 32 MiB.
pub const BODY_COMMIT: usize = 32 << 20;
/// `account/rotate-keys`: 256 MiB (api.md §4.15).
pub const BODY_ROTATE_KEYS: usize = 256 << 20;
/// Attachment part: 8 MiB + 64 KiB.
pub const BODY_ATTACHMENT_PART: usize = (8 << 20) + (64 << 10);
/// `POST /v1/pastes`: 2 MiB (api.md §18.4; the record is ≤ 1 MiB + 1 KiB before base64url).
pub const BODY_PASTE_CREATE: usize = 2 << 20;
/// Shortest paste record: `fmt ‖ wrapped key (72) ‖ ≥ 296` bytes (api.md §18.4).
pub const PASTE_RECORD_MIN: usize = 1 + 72 + 296;
/// Longest paste record: 1 MiB + 1 KiB (api.md §18.4).
pub const PASTE_RECORD_MAX: usize = (1 << 20) + (1 << 10);

/// Attachment part size (api.md §6: parts are `[n·8 MiB, …)`).
pub const ATTACHMENT_PART_SIZE: u64 = 8 << 20;
/// `overview` part, ciphertext bytes (64 KiB).
pub const OVERVIEW_MAX: usize = 64 << 10;
/// `details` part, ciphertext bytes (1 MiB).
pub const DETAILS_MAX: usize = 1 << 20;
/// Items per vault.
pub const ITEMS_PER_VAULT: u64 = 20_000;
/// Attachment, plaintext bytes (256 MiB).
pub const ATTACHMENT_MAX: u64 = 256 << 20;
/// Attachments per account, bytes (10 GiB).
pub const ATTACHMENTS_PER_ACCOUNT: u64 = 10 << 30;
/// Puts per commit (api.md §5.3).
pub const PUTS_PER_COMMIT: usize = 200;
/// Records per sync page (api.md §5.2).
pub const ITEMS_PAGE: usize = 500;

/// The `limits` object of `GET /v1/meta` (api.md §7.3).
pub fn meta_limits() -> serde_json::Value {
    serde_json::json!({
        "overview_max": OVERVIEW_MAX,
        "details_max": DETAILS_MAX,
        "items_per_vault": ITEMS_PER_VAULT,
        "attachment_max": ATTACHMENT_MAX,
        "attachments_per_account": ATTACHMENTS_PER_ACCOUNT,
        "attachment_part": ATTACHMENT_PART_SIZE,
        "puts_per_commit": PUTS_PER_COMMIT,
        "body_max": BODY_DEFAULT,
        "commit_body_max": BODY_COMMIT,
    })
}
