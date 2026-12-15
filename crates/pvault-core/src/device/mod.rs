//! Device signatures, the local unlock blob and the web-bundle manifest (crypto.md §8.1–§8.3, §16;
//! api.md §4.2–§4.4, §4.6, §4.8, §4.9). Owner: the Phase 1 `device` module agent.
//!
//! - Ed25519 keys and signatures go through [`crate::sig`], the crate's one strict verifier (RFC 8032
//!   pure, `verify_strict` plus canonical encodings); its [`SigError`]s map onto the
//!   [`DeviceError`] variants of the same name and code.
//! - [`SignAlg`], [`DevicePublicKey`]: `DeviceSignKP` public keys. The core **verifies** Ed25519 and
//!   ECDSA P-256 (IEEE P1363 `r ‖ s`, low-S only) but **signs** only Ed25519: P-256 device keys live in
//!   platform hardware (Secure Enclave, Keystore, TPM, WebCrypto), which signs the bytes
//!   [`DeviceLoginMessage::encode`] / [`DeviceOpMessage::encode`] return.
//! - [`DeviceLoginMessage`] (every [`Purpose`] except `op`) and [`DeviceOpMessage`] (every
//!   [`OpCode`] with its [`OpTarget`]). Both bind `sign_alg`. A verifier builds the message it expects
//!   from its own state (the stored challenge and purpose, the route's op code and target, the request
//!   body) and calls `verify` with the stored public key; it never trusts a message sent by the client.
//! - Step-up binding (D42): [`required_step_up`] and [`check_step_up`]. The server keeps the records and
//!   consumes them (single use); the core decides which purpose and target an operation needs and
//!   whether a record covers it within 5 minutes.
//! - The local unlock blob (§8.3, [`seal_local_unlock`], [`StoredLocalUnlock`]) with its `boot_id` and
//!   `not_after` policy checks, [`boot_marker`] (api.md §4.6), and the no-TPM Linux device-key blob
//!   ([`wrap_device_key`], [`unwrap_device_key`]).
//! - [`web_bundle`]: the `ReleaseSignKP`-signed web-bundle manifest (§16): encoding, signature,
//!   `release_counter` anti-rollback, file hashes and header values (CSP).
//!
//! Time is always a parameter (`now_ms`, Unix milliseconds); nothing here reads a clock.

mod aead;
pub mod approval;
pub mod keyless;
mod local;
pub mod local_tags;
mod message;
mod sign;
mod stepup;
pub mod web_bundle;

pub use keyless::{
    APPROVAL_CODE_LEN, ApprovalCode, ApprovalKeyMessage, DeviceApprovalMessage,
    app_attest_client_data_hash,
};
pub use local::{
    BOOT_ID_LEN, BOOT_MARKER_LEN, DEVICE_KEY_BLOB_LEN, LOCAL_BLOB_LEN, LocalUnlockContext,
    LocalWrapKey, PERSISTENT_BOOT_ID, StoredLocalUnlock, boot_marker, device_key_ad,
    encode_stored_local_unlock, local_unlock_ad, seal_local_unlock, unwrap_device_key,
    wrap_device_key,
};
pub use message::{
    CHALLENGE_LEN, CREDENTIAL_ID_MAX_LEN, DeviceKeyChangeMessage, DeviceLoginMessage,
    DeviceOpMessage, OpCode, OpTarget, Purpose, auth_key_hash,
};
pub use sign::{DevicePublicKey, P256PublicKey, SignAlg, fingerprint};
pub use stepup::{
    STEP_UP_MAX_AGE_MS, SessionId, StepUpAssertion, StepUpPurpose, StepUpRecord,
    check_key_remove_credentials, check_step_up, check_stepup_options, required_step_up,
    stepup_challenge, verify_stepup_assertion,
};

use crate::encoding::EncodingError;
use crate::rng::RngError;
use crate::sig::SigError;

/// Everything that can go wrong in this module. [`code`](Self::code) gives the stable snake_case code
/// the test vectors (crypto.md §13) and the API error details use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DeviceError {
    // --- keys and signatures ---
    /// `sign_alg` is not `0x01` (Ed25519) or `0x02` (ECDSA P-256).
    #[error("unknown sign_alg {0:#04x}")]
    UnknownSignAlg(u8),
    /// The public key bytes don't decode to a valid point (wrong length, not on the curve, P-256 not in
    /// 65 B uncompressed SEC1 form).
    #[error("invalid public key")]
    InvalidPublicKey,
    /// An Ed25519 public key in a non-canonical encoding (y ≥ p, or a negative zero x).
    #[error("non-canonical public key encoding")]
    NonCanonicalPublicKey,
    /// An Ed25519 public key of small order (a "weak" key that verifies forged signatures).
    #[error("weak (small-order) public key")]
    WeakPublicKey,
    /// The signature isn't 64 bytes, or a P-256 `r`/`s` is zero or not below the group order.
    #[error("malformed signature")]
    SignatureMalformed,
    /// An Ed25519 signature with `S ≥ L` (malleable) or a non-canonical `R` encoding.
    #[error("non-canonical signature")]
    SignatureNonCanonical,
    /// An Ed25519 signature whose `R` is a small-order point.
    #[error("signature R has small order")]
    SignatureSmallOrderR,
    /// A P-256 signature with high `s` (> n/2); only low-S is accepted (crypto.md §8.1).
    #[error("P-256 signature is not low-S")]
    SignatureHighS,
    /// The signature doesn't verify over this message with this key.
    #[error("signature does not verify")]
    SignatureInvalid,
    /// The message's `sign_alg` differs from the one stored with the key, or the core was asked to sign
    /// a message for an algorithm it doesn't sign with.
    #[error("sign_alg does not match the key")]
    SignAlgMismatch,

    // --- message contents ---
    /// A `purpose` code outside crypto.md §8.1's table.
    #[error("unknown purpose {0:#04x}")]
    UnknownPurpose(u8),
    /// An `op_code` outside crypto.md §8.1's table.
    #[error("unknown op_code {0:#04x}")]
    UnknownOpCode(u8),
    /// Purpose `op` in a device-login message (it signs device-op messages only).
    #[error("purpose op is only used with device-op messages")]
    PurposeMismatch,
    /// `auth_key` given for a purpose that signs 32 zero bytes, or missing for one that signs
    /// `SHA-256(auth_key)` (crypto.md §8.1, CR-11).
    #[error("auth_key binding does not fit the purpose")]
    AuthKeyBinding,
    /// The `target` doesn't fit the op code (wrong kind or length).
    #[error("target does not fit the op code")]
    TargetMismatch,
    /// A typed approval code that isn't 8 Crockford base32 characters (crypto.md §26.4).
    #[error("approval code malformed")]
    ApprovalCodeMalformed,

    // --- step-up (D42) ---
    /// The operation needs a YubiKey step-up and none is recorded.
    #[error("step-up required")]
    StepUpMissing,
    /// The step-up was made by another session.
    #[error("step-up belongs to another session")]
    StepUpOtherSession,
    /// The step-up was made for another purpose.
    #[error("step-up was for another purpose")]
    StepUpWrongPurpose,
    /// The step-up was made for another target.
    #[error("step-up was for another target")]
    StepUpWrongTarget,
    /// The step-up is older than 5 minutes (or dated in the future).
    #[error("step-up expired")]
    StepUpExpired,
    /// A step-up ceremony's challenge isn't the one derived from the purpose, target, account,
    /// device and nonce this client asked for (crypto.md §8.2, IP-9 weakness 1, D97), or the server
    /// sent no nonce: the touch could be spent on another operation, so the client doesn't assert.
    #[error("the step-up challenge doesn't match the operation it was asked for")]
    StepUpChallengeMismatch,

    // --- local blobs ---
    /// The local unlock blob was made in another boot (crypto.md §8.3: delete it unread).
    #[error("local unlock blob is from another boot")]
    StaleBootId,
    /// The local unlock blob is past its `not_after` (crypto.md §8.3: delete it unread).
    #[error("local unlock blob expired")]
    Expired,
    /// AEAD authentication failed: wrong key, wrong context or tampered bytes.
    #[error("decryption failed")]
    DecryptFailed,

    // --- web-bundle manifest (§16) ---
    /// `release_counter` is below the highest one seen for this origin (rollback).
    #[error("web-bundle release_counter below the highest seen")]
    ReleaseCounterRollback,
    /// A required security header is missing from the manifest.
    #[error("web-bundle manifest lacks a required header")]
    MissingHeader,
    /// A required path (`/`, `/ceremony`) is missing from the manifest.
    #[error("web-bundle manifest lacks a required path")]
    MissingFile,
    /// A fetched path isn't listed in the manifest.
    #[error("path not in the web-bundle manifest")]
    UnknownFile,
    /// A fetched file's SHA-256 differs from the manifest.
    #[error("file hash does not match the web-bundle manifest")]
    FileHashMismatch,
    /// A fetched file's content type differs from the manifest.
    #[error("content type does not match the web-bundle manifest")]
    ContentTypeMismatch,
    /// The served `content-security-policy` differs from the manifest (or is missing).
    #[error("content-security-policy does not match the web-bundle manifest")]
    CspMismatch,
    /// Another served security header differs from the manifest (or is missing).
    #[error("security header does not match the web-bundle manifest")]
    HeaderMismatch,

    // --- shared ---
    /// The bytes don't follow the encoding rules (crypto.md §1.1) or the field rules of the structure.
    #[error("malformed encoding: {0}")]
    Malformed(EncodingError),
    /// A field breaks its structure's rules (e.g. an upper-case header name, a relative path, an empty
    /// platform wrap). Same code as [`Malformed`](Self::Malformed).
    #[error("invalid field: {0}")]
    InvalidField(&'static str),
    /// Randomness was unavailable.
    #[error(transparent)]
    Rng(#[from] RngError),
}

impl From<SigError> for DeviceError {
    fn from(e: SigError) -> Self {
        match e {
            SigError::InvalidPublicKey => Self::InvalidPublicKey,
            SigError::NonCanonicalPublicKey => Self::NonCanonicalPublicKey,
            SigError::WeakPublicKey => Self::WeakPublicKey,
            SigError::SignatureMalformed => Self::SignatureMalformed,
            SigError::SignatureNonCanonical => Self::SignatureNonCanonical,
            SigError::SignatureSmallOrderR => Self::SignatureSmallOrderR,
            SigError::SignatureInvalid => Self::SignatureInvalid,
        }
    }
}

impl From<EncodingError> for DeviceError {
    fn from(e: EncodingError) -> Self {
        Self::Malformed(e)
    }
}

impl DeviceError {
    /// Stable snake_case code, as used in the test vectors' `"error"` field.
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnknownSignAlg(_) => "unknown_sign_alg",
            Self::InvalidPublicKey => "invalid_public_key",
            Self::NonCanonicalPublicKey => "non_canonical_public_key",
            Self::WeakPublicKey => "weak_public_key",
            Self::SignatureMalformed => "signature_malformed",
            Self::SignatureNonCanonical => "signature_non_canonical",
            Self::SignatureSmallOrderR => "signature_small_order_r",
            Self::SignatureHighS => "signature_high_s",
            Self::SignatureInvalid => "signature_invalid",
            Self::SignAlgMismatch => "sign_alg_mismatch",
            Self::UnknownPurpose(_) => "unknown_purpose",
            Self::UnknownOpCode(_) => "unknown_op_code",
            Self::PurposeMismatch => "purpose_mismatch",
            Self::AuthKeyBinding => "auth_key_binding",
            Self::TargetMismatch => "target_mismatch",
            Self::ApprovalCodeMalformed => "approval_code_malformed",
            Self::StepUpMissing => "step_up_missing",
            Self::StepUpOtherSession => "step_up_other_session",
            Self::StepUpWrongPurpose => "step_up_wrong_purpose",
            Self::StepUpWrongTarget => "step_up_wrong_target",
            Self::StepUpExpired => "step_up_expired",
            Self::StepUpChallengeMismatch => "step_up_challenge_mismatch",
            Self::StaleBootId => "stale_boot_id",
            Self::Expired => "expired",
            Self::DecryptFailed => "decrypt_failed",
            Self::ReleaseCounterRollback => "release_counter_rollback",
            Self::MissingHeader => "missing_header",
            Self::MissingFile => "missing_file",
            Self::UnknownFile => "unknown_file",
            Self::FileHashMismatch => "file_hash_mismatch",
            Self::ContentTypeMismatch => "content_type_mismatch",
            Self::CspMismatch => "csp_mismatch",
            Self::HeaderMismatch => "header_mismatch",
            Self::Malformed(_) | Self::InvalidField(_) => "malformed",
            Self::Rng(_) => "rng",
        }
    }
}
