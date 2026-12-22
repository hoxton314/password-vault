//! Vault data model: item types, fields and their CBOR payloads (data-model.md §1–§4).
//!
//! An item is two encrypted parts (crypto.md §4.1): the **overview** (what lists, search, the matcher
//! and the platform autofill indexes need) and the **details** (every secret). This module turns each
//! part into the CBOR `payload` that the envelope module frames, pads and encrypts (crypto.md §4.2),
//! and back:
//!
//! - [`encode_overview`] / [`decode_overview`], [`encode_details`] / [`decode_details`]. The item type
//!   ([`ItemType`], data-model.md §2.1) travels in the record, outside the payload, so decoding takes
//!   it as a parameter.
//! - [`Overview`] / [`Details`]: common fields ([`CommonOverview`], [`CommonDetails`], §2.3) plus a
//!   per-type body ([`OverviewBody`], [`DetailsBody`], §2.4–§2.9) plus [`Extra`], the unknown keys.
//! - Core-enforced rules that span fields or parts: password history and the rotation candidate
//!   ([`LoginDetails::set_password`] and friends), [`check_login_invariants`], folder cycles
//!   ([`effective_folder_parents`]), the single `vault_settings` item ([`canonical_vault_settings`]).
//!
//! # Encoding rules (data-model.md §1)
//!
//! - Map keys are text. Writers emit the known fields in the spec's CDDL order, then the unknown keys
//!   in the order they were read. Optional fields and empty lists are omitted; fields with a stated
//!   default (e.g. `Otp.alg`, `WebEntry.mode`) are always written and read as the default when absent.
//! - Readers reject: malformed CBOR, trailing bytes, any CBOR tag, `undefined` and other simple values
//!   (only `false`, `true`, `null` and floats are allowed), nesting deeper than [`MAX_DEPTH`], duplicate
//!   map keys at any level, a payload over the part limit ([`MAX_OVERVIEW_PAYLOAD`],
//!   [`MAX_DETAILS_PAYLOAD`]), missing required fields and wrong types. Decoding never panics.
//! - Unknown keys are kept at every map level and written back unchanged (§1.2 rule 1). Unknown enum
//!   values are kept verbatim (rule 2); each enum documents its restrictive meaning. A malformed or
//!   unknown URL entry or allowed frame origin is kept verbatim as a [`RawElement`] and is inert.
//! - Field limits (title length, tags, history and attempt caps, custom-field id uniqueness) are
//!   checked on decode only for parts whose `v` is at most [`SCHEMA_VERSION`]; a newer part may have
//!   relaxed them, and it is read-only anyway (rule 3). Writers enforce them.
//! - Times are `u64` milliseconds since the Unix epoch ([`Ms`]), always passed in; nothing here reads a
//!   clock. Ids are 16-byte byte strings (§1.3).
//!
//! # Secrets
//!
//! Secret fields are [`SecretString`](crate::secret::SecretString) / [`SecretBytes`](crate::secret::SecretBytes) /
//! [`SecretKey`](crate::secret::SecretKey); [`Details`] has no `Clone`. [`encode_details`] returns
//! [`SecretBytes`](crate::secret::SecretBytes). Intermediate CBOR trees and unknown keys are wiped on drop. ciborium itself may
//! leave short-lived copies in its own buffers (best effort, crypto.md §11).
//!
//! # NFC
//!
//! §1.1 says strings are NFC-normalised by the core on write. This module applies NFC to **display
//! text** only: titles, tags, notes, secure-note bodies, custom-field labels, attachment names. Values
//! that are typed into other systems (passwords, usernames, OTP and card data, custom-field values,
//! URLs) are written byte for byte, because NFC would change what is filled into a site.

mod cbor;
mod common;
mod enums;
mod item;
mod kinds;
mod login;
mod ops;
mod recipe;
mod rotation;

pub use cbor::{Extra, RawElement};
// The paste body codec (data-model §18.1) reads and writes CBOR through the same strict layer.
pub(crate) use cbor::{Fields, MapW, ZVal, check_duplicates, decode_value, encode_value};
pub(crate) use common::nfc;
pub use common::{
    AttachmentRef, CommonDetails, CommonOverview, CustomField, CustomFieldId, casefold_tag,
};
pub use enums::{
    AttemptVia, CandidateFate, ClosedReason, ConfirmMode, FieldKind, FoundBy, HistoryReason,
    HistoryVia, OtpAlg, OtpKind, RotationReason, RotationState, SourceKind, SubStep, WebMode,
};
pub use item::{
    Details, DetailsBody, Overview, OverviewBody, PartVersion, decode_details, decode_overview,
    encode_details, encode_overview,
};
pub use kinds::{
    Address, AgentPolicy, CardDetails, CardOverview, FolderOverview, IdentityDetails,
    IdentityOverview, KeyringBinding, KeyringSecretDetails, KeyringSecretOverview, MAX_NEVER_SAVE,
    QueueSettings, RotationLogDetails, RotationLogOverview, SecureNoteDetails, SshKeyDetails,
    SshKeyOverview, VaultSettingsDetails, VaultSettingsOverview,
};
pub use login::{
    AllowedFrameOrigin, AndroidAppEntry, CorrectionId, FieldCorrection, FieldCorrectionEntry,
    FrameOriginEntry, HistoryEntry, ImportSource, ItemIcon, LoginDetails, LoginOverview,
    MAX_CORRECTION_HOST, MAX_PASSKEY_LABEL_CHARS, Otp, PasskeyRef, PasskeySecret, StoredIcon,
    UrlEntry, WebEntry,
};
pub use ops::{
    InvariantError, attachments_consistent, canonical_vault_settings, check_login_invariants,
    effective_folder_parents, passkeys_consistent,
};
pub use recipe::{
    FormRecipeDetails, FormRecipeOverview, MAX_RECIPE_FIELDS, MAX_RECIPE_LINK_FIELD,
    MAX_RECIPE_TEXT, RecipeField, RecipeFieldEntry, RecipeFieldId, RecipeLink, RecipeValue,
};
pub use rotation::{
    Attempt, AttemptId, Candidate, GeneratorPolicy, RotationDetails, RotationOverview,
    RotationSubtasks,
};

/// Milliseconds since the Unix epoch, UTC (data-model.md §1.1 `ms`).
pub type Ms = u64;

/// The schema version this reader implements (data-model.md §1.2: v1 = `1`).
pub const SCHEMA_VERSION: u64 = 1;

/// Deepest nesting a reader accepts (data-model.md §1.1); the outermost map is level 1.
pub const MAX_DEPTH: usize = 32;

/// Largest overview ciphertext (data-model.md §5.4: 64 KiB).
pub const MAX_OVERVIEW_CIPHERTEXT: usize = 64 * 1024;
/// Largest details ciphertext (data-model.md §5.4: 1 MiB).
pub const MAX_DETAILS_CIPHERTEXT: usize = 1024 * 1024;

/// The largest CBOR payload whose framed, padded and encrypted part still fits `ciphertext_limit`:
/// part = nonce (24) ‖ AEAD(len u32 ‖ payload ‖ zero padding to a multiple of 256, minimum 256) ‖ tag
/// (16) (crypto.md §4.1, §4.2). `ciphertext_limit` must be at least 296.
pub const fn max_payload_for_ciphertext(ciphertext_limit: usize) -> usize {
    let padded = (ciphertext_limit - 24 - 16) / 256 * 256;
    padded - 4
}

/// Largest overview payload: 65 276 bytes (fits [`MAX_OVERVIEW_CIPHERTEXT`]).
pub const MAX_OVERVIEW_PAYLOAD: usize = max_payload_for_ciphertext(MAX_OVERVIEW_CIPHERTEXT);
/// Largest details payload: 1 048 316 bytes (fits [`MAX_DETAILS_CIPHERTEXT`]).
pub const MAX_DETAILS_PAYLOAD: usize = max_payload_for_ciphertext(MAX_DETAILS_CIPHERTEXT);

/// Longest title, in Unicode scalar values (data-model.md §2.3).
pub const MAX_TITLE_CHARS: usize = 256;
/// Most tags per item (data-model.md §4.3).
pub const MAX_TAGS: usize = 32;
/// Longest tag, in Unicode scalar values (data-model.md §4.3).
pub const MAX_TAG_CHARS: usize = 64;
/// Password history cap per item, newest first (data-model.md §2.4, OPEN-DM-7).
pub const MAX_HISTORY: usize = 100;
/// Rotation attempts cap, newest first (data-model.md §3.2).
pub const MAX_ATTEMPTS: usize = 50;
/// Largest attachment, plaintext bytes (data-model.md §5.4, OPEN-DM-4).
pub const MAX_ATTACHMENT_SIZE: u64 = 256 * 1024 * 1024;
/// Attachment STREAM chunk size in v1 (crypto.md §6): [`attachment::CHUNK_SIZE`](crate::attachment::CHUNK_SIZE).
pub const ATTACHMENT_CHUNK_SIZE: u64 = crate::attachment::CHUNK_SIZE as u64;
/// Most items per vault (data-model.md §5.4); for the sync layer, not checked per part.
pub const MAX_ITEMS_PER_VAULT: usize = 20_000;
/// Default trash retention (data-model.md §2.9).
pub const DEFAULT_TRASH_RETENTION_DAYS: u64 = 30;
/// Allowed trash retention range in days (data-model.md §2.9).
pub const TRASH_RETENTION_DAYS: core::ops::RangeInclusive<u64> = 1..=365;
/// Most lookup attributes per `keyring_secret` item (data-model.md §2.10). libsecret schemas allow
/// 32; 64 leaves room for clients that add their own.
pub const MAX_KEYRING_ATTRIBUTES: usize = 64;
/// Longest `keyring_secret` attribute name, in Unicode scalar values (§2.10; same as a title).
pub const MAX_KEYRING_ATTRIBUTE_NAME_CHARS: usize = 256;
/// Longest `keyring_secret` attribute value, in Unicode scalar values (§2.10; fits URLs and paths).
pub const MAX_KEYRING_ATTRIBUTE_VALUE_CHARS: usize = 1024;
/// Longest `keyring_secret` content type, in Unicode scalar values (§2.10).
pub const MAX_KEYRING_CONTENT_TYPE_CHARS: usize = 256;
/// `keyring_secret` content type when absent (§2.10).
pub const KEYRING_DEFAULT_CONTENT_TYPE: &str = "text/plain";
/// `snooze_until` value meaning "never" (data-model.md §3.2).
pub const SNOOZE_NEVER: Ms = (1 << 63) - 1;

/// Which part of an item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// The overview part.
    Overview,
    /// The details part.
    Details,
}

/// Item type registry (data-model.md §2.1). The `u16` is visible to the server and bound into the AEAD
/// associated data (crypto.md §4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ItemType {
    /// `0x0001`: passwords, URLs, OTP, passkeys.
    Login,
    /// `0x0002`.
    SecureNote,
    /// `0x0003`.
    Card,
    /// `0x0004`.
    Identity,
    /// `0x0005`: served by the Linux ssh-agent.
    SshKey,
    /// `0x0006`: one Secret Service item (D8), served by the Linux daemon from the Keyring vault.
    KeyringSecret,
    /// `0x0007`: a custom form recipe (form-fill.md §14, data-model.md §22.2).
    FormRecipe,
    /// `0x0100`: a folder (§4.2).
    Folder,
    /// `0x0101`: one per vault (§4.1).
    VaultSettings,
    /// `0x0102`: agent audit log, reserved until an agent exists (D50).
    RotationLog,
    /// Any other value, including the experimental range `0x8000`–`0xFFFF`: listed as "Unsupported
    /// item", read-only, never filled, never deleted except by an explicit user action (§1.2 rule 4).
    Unknown(u16),
}

impl ItemType {
    /// From the record's `item_type`.
    pub fn from_u16(v: u16) -> Self {
        match v {
            0x0001 => Self::Login,
            0x0002 => Self::SecureNote,
            0x0003 => Self::Card,
            0x0004 => Self::Identity,
            0x0005 => Self::SshKey,
            0x0006 => Self::KeyringSecret,
            0x0007 => Self::FormRecipe,
            0x0100 => Self::Folder,
            0x0101 => Self::VaultSettings,
            0x0102 => Self::RotationLog,
            other => Self::Unknown(other),
        }
    }

    /// The record's `item_type`.
    pub fn to_u16(self) -> u16 {
        match self {
            Self::Login => 0x0001,
            Self::SecureNote => 0x0002,
            Self::Card => 0x0003,
            Self::Identity => 0x0004,
            Self::SshKey => 0x0005,
            Self::KeyringSecret => 0x0006,
            Self::FormRecipe => 0x0007,
            Self::Folder => 0x0100,
            Self::VaultSettings => 0x0101,
            Self::RotationLog => 0x0102,
            Self::Unknown(v) => v,
        }
    }

    /// Whether this reader knows the type.
    pub fn is_known(self) -> bool {
        !matches!(self.canonical(), Self::Unknown(_))
    }

    /// Normalises an [`Unknown`](Self::Unknown) holding a registered value to its variant.
    pub fn canonical(self) -> Self {
        Self::from_u16(self.to_u16())
    }
}

/// Why a payload could not be decoded or encoded. Messages name fields, never values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ModelError {
    /// Not well-formed CBOR (truncated, reserved head, invalid UTF-8, stray break).
    #[error("malformed CBOR")]
    Malformed,
    /// Bytes after the one top-level item.
    #[error("trailing bytes after the payload")]
    TrailingBytes,
    /// Nesting deeper than [`MAX_DEPTH`].
    #[error("nested deeper than {MAX_DEPTH} levels")]
    TooDeep,
    /// A CBOR tag (none are allowed).
    #[error("CBOR tags are not allowed")]
    TagNotAllowed,
    /// `undefined` or a simple value other than `false`/`true`/`null`.
    #[error("CBOR simple value not allowed")]
    SimpleNotAllowed,
    /// A map has the same key twice.
    #[error("duplicate map key")]
    DuplicateKey,
    /// The payload is over the part limit.
    #[error("{part:?} payload of {len} bytes exceeds {max}")]
    TooLarge {
        /// Which part.
        part: Part,
        /// Payload length.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// A value that must be a map isn't.
    #[error("`{field}` is not a map")]
    NotAMap {
        /// The field.
        field: &'static str,
    },
    /// A known map has a non-text key.
    #[error("`{field}` has a non-text key")]
    NonTextKey {
        /// The map.
        field: &'static str,
    },
    /// A required field is missing.
    #[error("missing field `{field}`")]
    MissingField {
        /// The field.
        field: &'static str,
    },
    /// A field has the wrong CBOR type (or an integer out of range).
    #[error("wrong type for `{field}`")]
    WrongType {
        /// The field.
        field: &'static str,
    },
    /// A field breaks a constraint.
    #[error("invalid `{field}`: {reason}")]
    InvalidValue {
        /// The field.
        field: &'static str,
        /// What is wrong.
        reason: &'static str,
    },
    /// `v` is 0.
    #[error("unsupported schema version 0")]
    UnsupportedVersion,
    /// The part needs a newer reader (`min_reader` > [`SCHEMA_VERSION`]) and may not be re-encoded
    /// (§1.2 rule 3). Re-encrypting such an item unchanged works on its plaintext bytes, not through
    /// the model.
    #[error("part needs a newer reader and is read-only")]
    ReadOnly,
}

impl ModelError {
    /// A stable code for tests and bindings.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::TrailingBytes => "trailing_bytes",
            Self::TooDeep => "too_deep",
            Self::TagNotAllowed => "tag_not_allowed",
            Self::SimpleNotAllowed => "simple_not_allowed",
            Self::DuplicateKey => "duplicate_key",
            Self::TooLarge { .. } => "too_large",
            Self::NotAMap { .. } => "not_a_map",
            Self::NonTextKey { .. } => "non_text_key",
            Self::MissingField { .. } => "missing_field",
            Self::WrongType { .. } => "wrong_type",
            Self::InvalidValue { .. } => "invalid_value",
            Self::UnsupportedVersion => "unsupported_version",
            Self::ReadOnly => "read_only",
        }
    }
}

/// Decode context: strict field limits only for parts at or below our schema version.
#[derive(Clone, Copy)]
pub(crate) struct Ctx {
    pub(crate) strict: bool,
}

pub(crate) fn invalid(field: &'static str, reason: &'static str) -> ModelError {
    ModelError::InvalidValue { field, reason }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_limits_fit_the_ciphertext_limits() {
        assert_eq!(MAX_OVERVIEW_PAYLOAD, 65_276);
        assert_eq!(MAX_DETAILS_PAYLOAD, 1_048_316);
        for (limit, max) in [
            (MAX_OVERVIEW_CIPHERTEXT, MAX_OVERVIEW_PAYLOAD),
            (MAX_DETAILS_CIPHERTEXT, MAX_DETAILS_PAYLOAD),
        ] {
            let ct = |len: usize| 24 + (4 + len).div_ceil(256).max(1) * 256 + 16;
            assert!(ct(max) <= limit);
            assert!(ct(max + 1) > limit);
        }
    }

    #[test]
    fn item_type_registry_round_trips() {
        for v in [
            1u16, 2, 3, 4, 5, 6, 7, 0x100, 0x101, 0x102, 0, 8, 0x8000, 0xffff,
        ] {
            assert_eq!(ItemType::from_u16(v).to_u16(), v);
        }
        assert_eq!(ItemType::from_u16(0x0005), ItemType::SshKey);
        assert_eq!(ItemType::from_u16(0x0006), ItemType::KeyringSecret);
        assert_eq!(ItemType::from_u16(0x0007), ItemType::FormRecipe);
        assert_eq!(ItemType::FormRecipe.to_u16(), 0x0007);
        assert!(ItemType::KeyringSecret.is_known());
        assert!(ItemType::FormRecipe.is_known());
        assert!(!ItemType::from_u16(0x0008).is_known());
        assert_eq!(ItemType::Unknown(6).canonical(), ItemType::KeyringSecret);
        assert!(!ItemType::from_u16(0x8000).is_known());
        assert!(ItemType::Unknown(1).is_known());
        assert_eq!(ItemType::Unknown(1).canonical(), ItemType::Login);
    }
}
