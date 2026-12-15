//! Pastes (D72, crypto.md §23, data-model.md §18, api.md §18, paste.md): a per-user store of text and
//! files sent between the account's own devices, end-to-end encrypted under a per-account
//! `PasteRootKey`.
//!
//! - **Root** ([`root`], §23.2): [`PasteRootKey`] sealed with HPKE (X-Wing, exactly the suite and
//!   checks of §3.3) to the user's own `UserKP.pk` and signed by `UserSignKP`
//!   ([`seal_paste_root`]). A served grant is untrusted ([`PasteRootGrant`]) until
//!   [`verify_paste_root`] checks the signature under the key of its `user_key_epoch` from the
//!   **verified** account chain; only that produces a [`VerifiedPasteRoot`], and only
//!   [`open_paste_root`] (current epoch only, 1168 B, small-order checks) turns it into the key.
//! - **Record** ([`record`], §23.3): `fmt ‖ wrapped_paste_key ‖ body`, a fresh [`PasteKey`] per paste
//!   wrapped under the root, the body framed and padded as §4.2 under an AD rebuilt from the
//!   [`PasteHeader`] ([`PasteAd`]): sender, creation time, one-time flag and target are bound.
//! - **Body** ([`body`], data-model §18.1): [`PasteBody`] / [`PasteFile`] CBOR with the §1.2
//!   versioning rules ([`encode_paste_body`], [`decode_paste_body`]).
//! - **Files** ([`file`](mod@file), §23.4): the §6 STREAM under a fresh [`FileKey`] with the paste AD.
//! - **Lists and client checks** ([`list`], §23.5, api §18.4): sorting, expiry grace, liveness
//!   ([`is_live_arrival`]: which arrivals may be notified or auto-copied).
//! - **Vault-secret matching** ([`matching`], §23.7): [`MatchSet`], HMAC tags under a per-build key.
//! - **Socket helpers** ([`ws`], api §18.5): [`ws_auth_message`], [`parse_ws_message`].
//!
//! The network flows (`ensure_paste_root`, `prepare_paste`, `upload_paste`, `list_pastes`, …) are on
//! [`Client`](crate::client::Client). Everything secret is in zeroizing types; `Debug` prints ids and
//! sizes only.

pub mod body;
pub mod file;
pub mod list;
pub mod matching;
pub mod record;
pub mod root;
pub mod ws;

pub use body::{
    PasteBody, PasteContent, PasteFile, PasteSource, decode_paste_body, encode_paste_body,
};
pub use file::{FileKey, PasteFileContext, decrypt_paste_file, encrypt_paste_file, paste_file_ad};
pub use list::{
    LIVE_UNLOCK_TOLERANCE_MS, LIVE_WINDOW_MS, LiveArrival, is_expired, is_live_arrival,
    sort_headers,
};
pub use matching::{MatchSet, MatchSetBuilder, collect_match_values};
pub use record::{
    FLAG_ONE_TIME, PasteAd, PasteHeader, PasteId, PasteKey, open_paste, open_paste_record,
    seal_paste, seal_paste_record,
};
pub use root::{
    MAX_ROOT_EPOCH_JUMP, PasteRootContext, PasteRootGrant, PasteRootKey, VerifiedPasteRoot,
    next_root_epoch, open_paste_root, seal_paste_root, verify_paste_root,
};
pub use ws::{WsEvent, parse_ws_message, ws_auth_message};

use crate::attachment::AttachmentError;
use crate::envelope::EnvelopeError;
use crate::keys::KeysError;
use crate::model::ModelError;
use crate::rng::RngError;

/// The record's format byte (§23.3).
pub const PASTE_FMT: u8 = crate::encoding::FMT_V1;
/// A paste-root grant: `enc (1120) ‖ ct (32) ‖ tag (16)` (§23.2, as §3.3).
pub const ROOT_GRANT_LEN: usize = crate::keys::GRANT_LEN;
/// `wrapped_paste_key`: `nonce ‖ ct(32) ‖ tag` (§23.3).
pub const WRAPPED_PASTE_KEY_LEN: usize = crate::envelope::WRAPPED_ITEM_KEY_LEN;
/// Largest body payload: the details-part limit, 1 048 316 B (§23.3, data-model §5.4).
pub const MAX_BODY_PAYLOAD: usize = crate::model::MAX_DETAILS_PAYLOAD;
/// Shortest record: `fmt ‖ wrapped key ‖ nonce ‖ 256 B padded plaintext ‖ tag` (api §18.4).
pub const MIN_RECORD_LEN: usize = 1 + WRAPPED_PASTE_KEY_LEN + 24 + 256 + 16;
/// Longest record a writer produces: the body at [`MAX_BODY_PAYLOAD`] (its padded plaintext is
/// exactly `MAX_BODY_PAYLOAD + 4`, a multiple of 256).
pub const MAX_RECORD_LEN: usize = 1 + WRAPPED_PASTE_KEY_LEN + 24 + MAX_BODY_PAYLOAD + 4 + 16;
/// A paste counts as expired once its `expires_at` is this far in the past by the device clock
/// (§23.5 check 4).
pub const EXPIRY_GRACE_MS: u64 = 2 * 60 * 1000;
/// Default lifetime of a new paste (D72 P8).
pub const DEFAULT_LIFETIME_MS: u64 = 7 * DAY_MS;
/// Lifetime of a new Secret paste unless the user chose one (D72 P5).
pub const SECRET_LIFETIME_MS: u64 = 10 * 60 * 1000;
/// Lifetime of a Secret paste sent by clipboard sync (paste.md §7.3).
pub const SYNC_SECRET_LIFETIME_MS: u64 = 2 * 60 * 1000;
/// Shortest lifetime the server accepts (api §18.4).
pub const MIN_LIFETIME_MS: u64 = 60 * 1000;
/// Longest finite lifetime the server accepts (api §18.4); `None` means never.
pub const MAX_LIFETIME_MS: u64 = 366 * DAY_MS;
/// Default server file limit, plaintext (data-model §18.3, D72 P7).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 100 * 1024 * 1024;
/// The largest file limit a server may be configured with (data-model §18.3).
pub const MAX_FILE_BYTES_CEILING: u64 = 256 * 1024 * 1024;
/// Longest title, in Unicode scalar values (data-model §18.1).
pub const MAX_TITLE_CHARS: usize = 256;
/// Longest file name and MIME type, in Unicode scalar values (data-model §18.1).
pub const MAX_FILE_NAME_CHARS: usize = 255;
/// Longest MIME type, in Unicode scalar values (data-model §18.1).
pub const MAX_MIME_CHARS: usize = 255;
/// Longest `page_url`, in bytes ("≤ 8 KiB", data-model §18.1).
pub const MAX_PAGE_URL_BYTES: usize = 8 * 1024;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// Why a paste operation failed. Messages never contain paste content or key material;
/// [`code`](Self::code) is the stable string used in the test vectors and bindings.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum PasteError {
    /// The RNG failed; nothing was produced.
    #[error(transparent)]
    Rng(#[from] RngError),
    /// HPKE seal/open of the root grant failed (wrong key, modified grant, small-order point …).
    #[error(transparent)]
    Keys(#[from] KeysError),
    /// The key wrap or the body didn't open (wrong root, AD of another paste or header, framing).
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    /// The file STREAM failed (truncated, modified, hash or size mismatch).
    #[error(transparent)]
    Attachment(#[from] AttachmentError),
    /// The body breaks data-model §18.1 (CBOR rules, fields, limits).
    #[error(transparent)]
    Model(#[from] ModelError),
    /// `user_key_epoch` or `paste_root_epoch` is 0; both start at 1 (§23.2).
    #[error("epoch must be at least 1")]
    InvalidEpoch,
    /// The grant names another account than the verified chain.
    #[error("paste-root grant of another account")]
    WrongAccount,
    /// The verified account chain has no key for the grant's `user_key_epoch` (sync first).
    #[error("no verified user key for the grant's epoch")]
    UnknownUserEpoch,
    /// The grant's signature doesn't verify under the epoch's `user_ed25519_pk` (§23.2): never open
    /// or write under it.
    #[error("paste-root grant signature invalid")]
    RootSignatureInvalid,
    /// A verified grant whose `paste_root_epoch` is below this device's HWM (§23.5 check 6): the
    /// server serves an older root. Raise the same client-side alert as a manifest rollback
    /// ([`is_rollback_detected`](Self::is_rollback_detected)), but don't lock: only the paste feature
    /// stays off.
    #[error("paste-root grant is older than one this device verified")]
    RootRollback,
    /// The next root epoch would be one the server refuses (`u32::MAX`, or more than 65 536 above the
    /// stored epoch, api.md §18.3): nothing is sent.
    #[error("paste root epoch out of range")]
    EpochOutOfRange,
    /// The grant is for an older user key epoch, whose X-Wing seed this device no longer holds: pastes
    /// are unavailable until a reset (§23.2).
    #[error("paste-root grant is for an older user key epoch")]
    RootStaleEpoch,
    /// No paste root is open in this session: call `ensure_paste_root` first.
    #[error("paste root not open")]
    NoRoot,
    /// The paste belongs to another root epoch (a reset root, §23.5 check 2).
    #[error("paste belongs to another root epoch")]
    RootEpochMismatch,
    /// A grant or signature has the wrong length.
    #[error("paste-root grant malformed")]
    GrantMalformed,
    /// Flag bits 1–7 set (§23.3).
    #[error("paste flags have reserved bits set")]
    BadFlags,
    /// The record's format byte isn't `0x01`.
    #[error("unsupported paste record format {0:#04x}")]
    UnsupportedFormat(u8),
    /// The record is shorter or longer than any record a writer produces.
    #[error("paste record has an impossible length")]
    RecordMalformed,
    /// The body payload is over [`MAX_BODY_PAYLOAD`].
    #[error("paste body too large")]
    BodyTooLarge,
    /// A body with `kind = "file"` on a paste without a blob (§23.5 check 3).
    #[error("file paste without a blob")]
    FileWithoutBlob,
    /// The file is over the server's limit (refused before encryption, paste.md §4).
    #[error("file larger than the paste limit")]
    FileTooLarge,
    /// A lifetime outside 60 s – 366 days.
    #[error("paste lifetime out of range")]
    InvalidLifetime,
    /// The paste's `expires_at` has passed (§23.5 check 4).
    #[error("paste expired")]
    Expired,
    /// The paste was taken or deleted in this session (§23.5 check 4).
    #[error("paste already taken or deleted")]
    Gone,
    /// A one-time paste can only be taken (api §18.4).
    #[error("one-time paste: take it")]
    OneTime,
    /// Not a text paste.
    #[error("not a text paste")]
    NotText,
    /// Not a file paste.
    #[error("not a file paste")]
    NotFile,
    /// A served header changed a field bound in the AD (sender, target, creation time, one-time
    /// flag, root epoch) of a paste this session opened (§23.5 check 7): its plaintext is dropped and
    /// it shows as unreadable.
    #[error("a bound header field changed")]
    HeaderChanged,
    /// A take answer for a paste that isn't one-time (§23.5 check 7).
    #[error("take answer for a paste that isn't one-time")]
    NotOneTime,
    /// Not in the current list or cache.
    #[error("unknown paste")]
    UnknownPaste,
    /// The server answered for another paste id than the one asked for.
    #[error("server answered for another paste")]
    IdMismatch,
}

impl PasteError {
    /// Whether this is the `rollback_detected` alert class (api §5.2) that a manifest rollback also
    /// raises: [`PasteError::RootRollback`]. It does not lock the vault (§23.5 check 6).
    pub fn is_rollback_detected(&self) -> bool {
        matches!(self, Self::RootRollback)
    }

    /// Stable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Rng(e) => e.code(),
            Self::Keys(e) => e.code(),
            Self::Envelope(e) => e.code(),
            Self::Attachment(e) => e.code(),
            Self::Model(e) => e.code(),
            Self::InvalidEpoch => "invalid_epoch",
            Self::WrongAccount => "paste_root_wrong_account",
            Self::UnknownUserEpoch => "paste_root_unknown_epoch",
            Self::RootSignatureInvalid => "paste_root_signature_invalid",
            Self::RootStaleEpoch => "paste_root_stale_epoch",
            Self::RootRollback => "paste_root_rollback",
            Self::EpochOutOfRange => "paste_root_epoch_out_of_range",
            Self::NoRoot => "paste_root_not_open",
            Self::RootEpochMismatch => "paste_root_epoch_mismatch",
            Self::GrantMalformed => "grant_malformed",
            Self::BadFlags => "paste_bad_flags",
            Self::UnsupportedFormat(_) => "unsupported_format",
            Self::RecordMalformed => "paste_record_malformed",
            Self::BodyTooLarge => "paste_body_too_large",
            Self::FileWithoutBlob => "paste_file_without_blob",
            Self::FileTooLarge => "paste_file_too_large",
            Self::InvalidLifetime => "paste_invalid_lifetime",
            Self::Expired => "paste_expired",
            Self::Gone => "paste_gone",
            Self::OneTime => "paste_one_time",
            Self::NotText => "paste_not_text",
            Self::NotFile => "paste_not_file",
            Self::HeaderChanged => "paste_header_changed",
            Self::NotOneTime => "paste_not_one_time",
            Self::UnknownPaste => "paste_unknown",
            Self::IdMismatch => "paste_id_mismatch",
        }
    }
}

#[cfg(test)]
mod tests;
