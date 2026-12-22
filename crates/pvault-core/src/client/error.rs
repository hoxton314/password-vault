//! Errors of the client flows (api.md §1.7).
//!
//! [`Error::Api`] carries the server's error object: the stable `code`, `retry_after_s` and the
//! per-code `details` (never secrets, api.md §1.7). Everything the client itself refuses (a response it
//! can't parse, a registration answered by another key, core verification) has its own variant.
//! [`Error::code`] gives a stable snake_case code like every other module of the crate.

use super::transport::TransportError;

/// The error object of an API response (api.md §1.7).
#[derive(Debug, Clone, PartialEq)]
pub struct ApiError {
    /// HTTP status.
    pub status: u16,
    /// The stable code (`manifest_conflict`, `session_expired`, …). Compare with [`ApiError::is`].
    pub code: String,
    /// English text for logs, never shown raw to users.
    pub message: String,
    /// Seconds to wait before retrying (`429 rate_limited`), from the body or the `Retry-After` header.
    pub retry_after_s: Option<u64>,
    /// Per-code details (`head_seq`, `reason`, `items`, …). `Null` when absent.
    pub details: serde_json::Value,
}

impl ApiError {
    /// Whether the code is `code`.
    pub fn is(&self, code: &str) -> bool {
        self.code == code
    }

    /// `details.reason`, if it is a string.
    pub fn reason(&self) -> Option<&str> {
        self.details
            .get("reason")
            .and_then(serde_json::Value::as_str)
    }

    /// The code as one of the known static strings (api.md §1.7), or `"api_error"` for a code this
    /// client doesn't know.
    pub fn static_code(&self) -> &'static str {
        KNOWN_CODES
            .iter()
            .find(|c| **c == self.code)
            .copied()
            .unwrap_or("api_error")
    }
}

impl core::fmt::Display for ApiError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "server answered {} {}", self.status, self.code)
    }
}

/// Every code of api.md §1.7.
const KNOWN_CODES: &[&str] = &[
    "bad_request",
    "unauthenticated",
    "session_expired",
    "session_ended",
    "session_node_mismatch",
    "invalid_credentials",
    "signature_invalid",
    "device_revoked",
    "mp_required",
    "gate_denied",
    "csrf",
    "forbidden",
    "native_app_required",
    "stepup_required",
    "webauthn_required",
    "signup_closed",
    "setup_token_invalid",
    "not_found",
    "manifest_conflict",
    "item_conflict",
    "item_deleted",
    "min_security_keys",
    "recovery_pending",
    "recovery_cancelled",
    "upload_conflict",
    "paste_root_exists",
    "paste_root_epoch",
    "paste_one_time",
    "paste_not_one_time",
    "attachment_exists",
    "attachment_linked",
    "cursor_expired",
    "ceremony_expired",
    "range_not_satisfiable",
    "too_large",
    "manifest_invalid",
    "kdf_below_floor",
    "webauthn_failed",
    "idempotency_mismatch",
    "blob_invalid",
    "already_processed",
    "client_too_old",
    "rate_limited",
    "upstream_unavailable",
    "unavailable",
    "internal",
];

/// Everything a client flow can fail with. Messages never contain secret values.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// No HTTP response (connection, timeout, broken stream).
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// The server answered with an API error (api.md §1.7).
    #[error("{0}")]
    Api(Box<ApiError>),
    /// A response that doesn't follow the API (bad JSON, missing field, wrong length, unexpected
    /// status). Names the response, never its content.
    #[error("unexpected response: {0}")]
    Protocol(&'static str),
    /// A core check refused something (manifest verification, decryption, KDF checks, …).
    #[error(transparent)]
    Core(Box<crate::Error>),
    /// The device signer (TPM, platform key) failed.
    #[error("device signer failed: {0}")]
    Signer(String),
    /// A registration ceremony was answered by another key than the one this client's own
    /// `makeCredential` created (api.md §4.5 "Who answered a registration", TM-R53): stop, don't
    /// finish.
    #[error("the ceremony was answered by another security key")]
    RegistrationMismatch,
    /// The flow needs a session and there is none (signed out or locked).
    #[error("not signed in")]
    NotSignedIn,
    /// The flow needs the vault keys and the client is locked or hasn't synced yet.
    #[error("vault is locked")]
    Locked,
    /// The flow needs the `AuthKey` of an `MP` entry in this unlock (a quick unlock has none):
    /// ask for the `MP` again.
    #[error("master password required")]
    MasterPasswordRequired,
    /// No such vault in the verified account head.
    #[error("unknown vault")]
    UnknownVault,
    /// The personal vault can't be picked: the account owns no vault besides the Keyring vault
    /// ([`PersonalVaultError::NoOwnedVault`](super::PersonalVaultError::NoOwnedVault)).
    #[error("the account owns no vault")]
    NoOwnedVault,
    /// The personal vault can't be picked: several owned vaults and none has an `hibp_decoy_key`
    /// ([`PersonalVaultError::VaultChoiceRequired`](super::PersonalVaultError::VaultChoiceRequired)).
    #[error("more than one owned vault: choose one")]
    VaultChoiceRequired,
    /// Refused to create an `hibp_decoy_key`: another owned vault already holds one, and the key is
    /// set once per account (api.md §7.1 CR-9).
    #[error("another vault already holds the HIBP decoy key")]
    HibpDecoyKeyElsewhere,
    /// No such item in the vault.
    #[error("unknown item")]
    UnknownItem,
    /// The item has a part this reader can't write (data-model §1.2 rule 3, unknown item type).
    #[error("item is read-only in this version")]
    ReadOnlyItem,
    /// A commit still conflicted after the retries of api.md §5.5.
    #[error("the vault kept changing; try again")]
    ConflictRetriesExhausted,
    /// The typed recovery kit doesn't match the one just generated (crypto §7.4 self-test).
    #[error("recovery kit self-test failed")]
    KitSelfTest,
    /// A claim's chain or bundle doesn't fit (crypto §7.3): the served head isn't bound to the bundle
    /// the kit opened, or the claim answer doesn't match its chain.
    #[error("recovery claim does not verify")]
    ClaimInvalid,
    /// A vault key rotation is larger than one `rotate-keys` request may be (api.md §4.15: 20 000
    /// puts per vault, a 256 MiB body).
    #[error("the vault is too large to rotate in one request")]
    RotationTooLarge,
    /// A D74 device key upgrade that isn't allowed: only a software (Ed25519) key moves to a
    /// hardware P-256 key (crypto.md §25).
    #[error("this device key can't be upgraded to that key")]
    DeviceKeyNotUpgradable,
    /// "Never here" (D115) refused: `bad_url` (not a web page) or `too_many` (the list is full).
    #[error("can't change the list: {0}")]
    NeverSave(&'static str),
    /// This build doesn't allow keyless mode (`PVAULT_POLICY_ALLOW_KEYLESS = no`,
    /// install-policy.md §3.1): it refuses to sign up, recover or act into keyless mode, and
    /// refuses a server that claims the account is keyless.
    #[error("this app was built without keyless mode")]
    KeylessNotAllowed,
    /// Keyless mode needs a hardware (P-256) device key (crypto.md §26.2).
    #[error("keyless mode needs a hardware device key")]
    HardwareKeyRequired,
    /// A device key replacement (row 69 with `device_key`) failed without an answer, and the
    /// device list couldn't be read to tell whether the server applied it: keep **both** keys and
    /// ask again later ([`Client::device_key_swap_state`](super::Client::device_key_swap_state)).
    #[error("it isn't known yet whether the device key was replaced")]
    DeviceKeySwapUnknown,
    /// This device's own account-policy write loosens a value of the record it accepted without
    /// the evidence the loosening needs (install-policy §5, D94: a device's own write passes the
    /// same loosening check as a synced record). Nothing was written.
    #[error("this account policy change loosens a value without the approval it needs")]
    PolicyLooseningUnproven,
    /// The server's step-up ceremony isn't bound to the operation this client asked for: its
    /// challenge isn't the one derived from the purpose, target, account, device and the
    /// `stepup_nonce` it sent (or it sent none; crypto §8.2, IP-9 weakness 1, D97). No touch is
    /// asked for.
    #[error("the server asked for a security-key touch for another operation")]
    StepUpMismatch,
}

impl Error {
    /// Stable snake_case code. For [`Error::Api`] it is the server's code (api.md §1.7); for
    /// [`Error::Core`] the wrapped core error's code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Transport(e) => match e {
                TransportError::Connect(_) => "transport_connect",
                TransportError::Timeout => "transport_timeout",
                TransportError::Io(_) => "transport_io",
                TransportError::TooLarge => "transport_too_large",
            },
            Self::Api(e) => e.static_code(),
            Self::Protocol(_) => "protocol",
            Self::Core(e) => e.code(),
            Self::Signer(_) => "signer_failed",
            Self::RegistrationMismatch => "registration_mismatch",
            Self::NotSignedIn => "not_signed_in",
            Self::Locked => "locked",
            Self::MasterPasswordRequired => "mp_entry_required",
            Self::UnknownVault => "unknown_vault",
            Self::NoOwnedVault => "no_owned_vault",
            Self::VaultChoiceRequired => "vault_choice_required",
            Self::HibpDecoyKeyElsewhere => "hibp_decoy_key_elsewhere",
            Self::UnknownItem => "unknown_item",
            Self::ReadOnlyItem => "read_only_item",
            Self::ConflictRetriesExhausted => "conflict_retries_exhausted",
            Self::KitSelfTest => "kit_self_test_failed",
            Self::ClaimInvalid => "claim_invalid",
            Self::RotationTooLarge => "rotation_too_large",
            Self::DeviceKeyNotUpgradable => "device_key_not_upgradable",
            Self::NeverSave(code) => code,
            Self::KeylessNotAllowed => "keyless_not_allowed",
            Self::HardwareKeyRequired => "hardware_key_required",
            Self::DeviceKeySwapUnknown => "device_key_swap_unknown",
            Self::PolicyLooseningUnproven => "policy_loosening_unproven",
            Self::StepUpMismatch => "stepup_challenge_mismatch",
        }
    }

    /// The API error, if the server answered with one.
    pub fn api(&self) -> Option<&ApiError> {
        match self {
            Self::Api(e) => Some(e),
            _ => None,
        }
    }

    /// Whether this is the client-side `rollback_detected` alert class (api.md §5.2): a manifest
    /// rollback (lock and alert) or a paste-root rollback (alert only: the vault stays unlocked and the
    /// paste feature stays off, crypto §23.5 check 6).
    pub fn is_rollback_detected(&self) -> bool {
        match self {
            Self::Core(e) => e.is_rollback_detected(),
            _ => false,
        }
    }

    /// Whether the server answered with `code`.
    pub fn is_api(&self, code: &str) -> bool {
        self.api().is_some_and(|e| e.is(code))
    }

    /// `retry_after_s` of a `429`.
    pub fn retry_after_s(&self) -> Option<u64> {
        self.api().and_then(|e| e.retry_after_s)
    }
}

impl From<ApiError> for Error {
    fn from(e: ApiError) -> Self {
        Self::Api(Box::new(e))
    }
}

impl From<crate::Error> for Error {
    fn from(e: crate::Error) -> Self {
        match e {
            crate::Error::Client(c) => c,
            other => Self::Core(Box::new(other)),
        }
    }
}

macro_rules! core_from {
    ($($t:ty),+ $(,)?) => {
        $(impl From<$t> for Error {
            fn from(e: $t) -> Self {
                Self::Core(Box::new(crate::Error::from(e)))
            }
        })+
    };
}

core_from!(
    crate::encoding::EncodingError,
    crate::rng::RngError,
    crate::persist::PersistError,
    crate::kdf::KdfError,
    crate::kdf::RecoveryKitError,
    crate::keys::KeysError,
    crate::envelope::EnvelopeError,
    crate::attachment::AttachmentError,
    crate::manifest::ManifestError,
    crate::device::DeviceError,
    crate::model::ModelError,
    crate::model::InvariantError,
    crate::import::ApplyError,
    crate::sig::SigError,
    crate::passkey::PasskeyError,
    crate::otp::HotpStepError,
    crate::rotation::TransitionError,
    crate::icon::IconError,
    crate::formfill::teach::CorrectionError,
    crate::formfill::identity::IdentitySaveError,
    crate::formfill::card::CardSaveError,
    crate::formfill::recipe::RecipeError,
    crate::paste::PasteError,
);

/// `Result` with the client [`Error`].
pub type Result<T, E = Error> = core::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        let e = Error::from(ApiError {
            status: 409,
            code: "manifest_conflict".into(),
            message: String::new(),
            retry_after_s: None,
            details: serde_json::json!({ "head_seq": 3 }),
        });
        assert_eq!(e.code(), "manifest_conflict");
        assert!(e.is_api("manifest_conflict"));
        let e = Error::from(ApiError {
            status: 418,
            code: "teapot".into(),
            message: String::new(),
            retry_after_s: None,
            details: serde_json::Value::Null,
        });
        assert_eq!(e.code(), "api_error");
        let e = Error::from(crate::manifest::ManifestError::Rollback);
        assert_eq!(e.code(), "rollback");
        // Round trip through the crate error keeps the client variant.
        let c: crate::Error = Error::Locked.into();
        assert_eq!(c.module(), "client");
        assert_eq!(Error::from(c), Error::Locked);
    }
}
