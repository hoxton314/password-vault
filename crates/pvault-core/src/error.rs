//! The crate-level error, for the bindings (UniFFI, `wasm-bindgen`): one type that wraps every
//! module's error and keeps its stable [`code`](Error::code). Rust callers can keep using the module
//! errors; `?` converts any of them into [`Error`].
//!
//! Codes are unique within a module, not across modules (`malformed`, `decrypt_failed` appear in
//! several), so a binding reports [`module`](Error::module) and [`code`](Error::code) together.

use crate::attachment::AttachmentError;
use crate::device::DeviceError;
use crate::encoding::EncodingError;
use crate::envelope::EnvelopeError;
use crate::formfill::card::CardSaveError;
use crate::formfill::identity::IdentitySaveError;
use crate::formfill::recipe::RecipeError;
use crate::formfill::teach::CorrectionError;
use crate::generator::{GeneratorError, PolicyError};
use crate::health::HibpError;
use crate::icon::IconError;
use crate::import::{ApplyError, ImportError};
use crate::kdf::server::AuthHashError;
use crate::kdf::{KdfError, KitSelfTestError, RecoveryKitError};
use crate::keys::KeysError;
use crate::manifest::ManifestError;
use crate::matcher::{CertDigestError, EntryError, NormError, RegexError};
use crate::model::{InvariantError, ModelError};
use crate::otp::migration::MigrationError;
use crate::otp::{HotpStepError, OtpError, OtpUriError};
use crate::passkey::PasskeyError;
use crate::paste::PasteError;
use crate::persist::PersistError;
use crate::rng::RngError;
use crate::rotation::TransitionError;
use crate::secret::SecretLengthError;
use crate::sig::SigError;
use crate::strength::MpTooWeak;

/// Any error of the crate. Messages never contain secret values.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// [`crate::encoding`].
    #[error(transparent)]
    Encoding(#[from] EncodingError),
    /// [`crate::rng`].
    #[error(transparent)]
    Rng(#[from] RngError),
    /// [`crate::secret`].
    #[error(transparent)]
    SecretLength(#[from] SecretLengthError),
    /// [`crate::sig`].
    #[error(transparent)]
    Sig(#[from] SigError),
    /// [`crate::persist`].
    #[error(transparent)]
    Persist(#[from] PersistError),
    /// [`crate::kdf`]: `KdfParams` checks and derivation.
    #[error(transparent)]
    Kdf(#[from] KdfError),
    /// [`crate::kdf::server`]: `AuthHash` / `RecoveryAuthHash`.
    #[error(transparent)]
    AuthHash(#[from] AuthHashError),
    /// [`crate::kdf`]: the printed recovery kit.
    #[error(transparent)]
    RecoveryKit(#[from] RecoveryKitError),
    /// [`crate::kdf::kit_self_test`].
    #[error(transparent)]
    KitSelfTest(#[from] KitSelfTestError<KeysError>),
    /// [`crate::keys`].
    #[error(transparent)]
    Keys(#[from] KeysError),
    /// [`crate::envelope`].
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    /// [`crate::attachment`].
    #[error(transparent)]
    Attachment(#[from] AttachmentError),
    /// [`crate::manifest`].
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    /// [`crate::device`].
    #[error(transparent)]
    Device(#[from] DeviceError),
    /// [`crate::model`]: payload encoding.
    #[error(transparent)]
    Model(#[from] ModelError),
    /// [`crate::model`]: cross-field rules.
    #[error(transparent)]
    Invariant(#[from] InvariantError),
    /// [`crate::matcher`]: URL normalisation.
    #[error(transparent)]
    Url(#[from] NormError),
    /// [`crate::matcher`]: regex entries.
    #[error(transparent)]
    Regex(#[from] RegexError),
    /// [`crate::matcher`]: entry validation.
    #[error(transparent)]
    Entry(#[from] EntryError),
    /// [`crate::matcher`]: certificate digests.
    #[error(transparent)]
    CertDigest(#[from] CertDigestError),
    /// [`crate::otp`].
    #[error(transparent)]
    Otp(#[from] OtpError),
    /// [`crate::otp`]: `otpauth://` URIs.
    #[error(transparent)]
    OtpUri(#[from] OtpUriError),
    /// [`crate::otp::hotp_step`].
    #[error(transparent)]
    HotpStep(#[from] HotpStepError),
    /// [`crate::otp::migration`].
    #[error(transparent)]
    Migration(#[from] MigrationError),
    /// [`crate::generator`]: policy checks.
    #[error(transparent)]
    GeneratorPolicy(#[from] PolicyError),
    /// [`crate::generator`].
    #[error(transparent)]
    Generator(#[from] GeneratorError),
    /// [`crate::import`]: the CSV file was refused. Carries row numbers and columns, no cell values.
    #[error(transparent)]
    Import(#[from] ImportError),
    /// [`crate::import`]: a plan entry couldn't be applied to a vault item.
    #[error(transparent)]
    ImportApply(#[from] ApplyError),
    /// [`crate::strength`]: the `MP` was refused (D33, D56). Carries the estimate, nothing of the `MP`.
    #[error(transparent)]
    MpTooWeak(#[from] MpTooWeak),
    /// [`crate::passkey`]: the passkey authenticator and its checks.
    #[error(transparent)]
    Passkey(#[from] PasskeyError),
    /// [`crate::health`]: an HIBP range body that does not parse.
    #[error(transparent)]
    Hibp(#[from] HibpError),
    /// [`crate::client`]: the wire flows.
    #[error(transparent)]
    Client(#[from] crate::client::Error),
    /// [`crate::rotation`]: a refused queue transition.
    #[error(transparent)]
    Rotation(#[from] TransitionError),
    /// [`crate::icon`].
    #[error(transparent)]
    Icon(#[from] IconError),
    /// [`crate::formfill::teach`].
    #[error(transparent)]
    Correction(#[from] CorrectionError),
    /// [`crate::formfill::identity`]: an identity save or update.
    #[error(transparent)]
    IdentitySave(#[from] IdentitySaveError),
    /// [`crate::formfill::card`]: a card save or update.
    #[error(transparent)]
    CardSave(#[from] CardSaveError),
    /// [`crate::formfill::recipe`]: a form recipe read or save.
    #[error(transparent)]
    Recipe(#[from] RecipeError),
    /// Pastes (crypto.md §23).
    #[error(transparent)]
    Paste(#[from] PasteError),
}

impl Error {
    /// The wrapped error's stable code (the same string the module error's `code()` returns).
    pub fn code(&self) -> &'static str {
        match self {
            Self::Encoding(e) => e.code(),
            Self::Rng(e) => e.code(),
            Self::SecretLength(e) => e.code(),
            Self::Sig(e) => e.code(),
            Self::Persist(e) => e.code(),
            Self::Kdf(e) => e.code(),
            Self::AuthHash(e) => e.code(),
            Self::RecoveryKit(e) => e.code(),
            Self::KitSelfTest(e) => e.code(),
            Self::Keys(e) => e.code(),
            Self::Envelope(e) => e.code(),
            Self::Attachment(e) => e.code(),
            Self::Manifest(e) => e.code(),
            Self::Device(e) => e.code(),
            Self::Model(e) => e.code(),
            Self::Invariant(e) => e.code(),
            Self::Url(e) => e.code(),
            Self::Regex(e) => e.code(),
            Self::Entry(e) => e.code(),
            Self::CertDigest(e) => e.code(),
            Self::Otp(e) => e.code(),
            Self::OtpUri(e) => e.code(),
            Self::HotpStep(e) => e.code(),
            Self::Migration(e) => e.code(),
            Self::GeneratorPolicy(e) => e.code(),
            Self::Generator(e) => e.code(),
            Self::Import(e) => e.code(),
            Self::ImportApply(e) => e.code(),
            Self::MpTooWeak(e) => e.code(),
            Self::Passkey(e) => e.code(),
            Self::Hibp(e) => e.code(),
            Self::Client(e) => e.code(),
            Self::Rotation(e) => e.code(),
            Self::Icon(e) => e.code(),
            Self::Correction(e) => e.code(),
            Self::IdentitySave(e) => e.code(),
            Self::CardSave(e) => e.code(),
            Self::Recipe(e) => e.code(),
            Self::Paste(e) => e.code(),
        }
    }

    /// Whether this is the client-side `rollback_detected` alert class (api.md §5.2): a manifest
    /// rollback (which also locks) or a paste-root rollback (crypto.md §23.5 check 6, which doesn't).
    pub fn is_rollback_detected(&self) -> bool {
        match self {
            Self::Manifest(ManifestError::Rollback) => true,
            Self::Paste(e) => e.is_rollback_detected(),
            Self::Client(c) => c.is_rollback_detected(),
            _ => false,
        }
    }

    /// The module the error comes from, as a stable lower-case name.
    pub fn module(&self) -> &'static str {
        match self {
            Self::Encoding(_) => "encoding",
            Self::Rng(_) => "rng",
            Self::SecretLength(_) => "secret",
            Self::Sig(_) => "sig",
            Self::Persist(_) => "persist",
            Self::Kdf(_) | Self::AuthHash(_) | Self::RecoveryKit(_) | Self::KitSelfTest(_) => "kdf",
            Self::Keys(_) => "keys",
            Self::Envelope(_) => "envelope",
            Self::Attachment(_) => "attachment",
            Self::Manifest(_) => "manifest",
            Self::Device(_) => "device",
            Self::Model(_) | Self::Invariant(_) => "model",
            Self::Url(_) | Self::Regex(_) | Self::Entry(_) | Self::CertDigest(_) => "matcher",
            Self::Otp(_) | Self::OtpUri(_) | Self::HotpStep(_) | Self::Migration(_) => "otp",
            Self::GeneratorPolicy(_) | Self::Generator(_) => "generator",
            Self::Import(_) | Self::ImportApply(_) => "import",
            Self::MpTooWeak(_) => "strength",
            Self::Passkey(_) => "passkey",
            Self::Hibp(_) => "health",
            Self::Client(_) => "client",
            Self::Rotation(_) => "rotation",
            Self::Icon(_) => "icon",
            Self::Correction(_) => "formfill",
            Self::IdentitySave(_) | Self::CardSave(_) | Self::Recipe(_) => "formfill",
            Self::Paste(_) => "paste",
        }
    }
}

/// `Result` with the crate-level [`Error`].
pub type Result<T, E = Error> = core::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap<E: Into<Error>>(e: E) -> Error {
        e.into()
    }

    #[test]
    fn codes_and_modules_pass_through() {
        let cases = [
            (
                wrap(KeysError::GrantHashMismatch),
                "keys",
                "grant_hash_mismatch",
            ),
            (wrap(ManifestError::Rollback), "manifest", "rollback"),
            (wrap(SigError::WeakPublicKey), "sig", "weak_public_key"),
            (wrap(DeviceError::StaleBootId), "device", "stale_boot_id"),
            (
                wrap(EnvelopeError::DecryptFailed),
                "envelope",
                "decrypt_failed",
            ),
            (
                wrap(AttachmentError::SizeMismatch),
                "attachment",
                "size_mismatch",
            ),
            (wrap(KdfError::Downgraded), "kdf", "kdf_downgraded"),
            (
                wrap(KitSelfTestError::<KeysError>::BundleHashMismatch),
                "kdf",
                "bundle_hash_mismatch",
            ),
            (
                wrap(PersistError::NewerVersion {
                    found: 2,
                    supported: 1,
                }),
                "persist",
                "state_newer_version",
            ),
            (wrap(EntryError::Unreadable), "matcher", "unreadable_entry"),
            (wrap(NormError::NoHost), "matcher", "no_host"),
            (wrap(InvariantError::NoCandidate), "model", "no_candidate"),
            (wrap(RngError::Os), "rng", "rng_failed"),
            (wrap(EncodingError::Unsorted), "encoding", "unsorted"),
            (wrap(ImportError::NoHeader), "import", "import_no_header"),
            (wrap(ApplyError::NotALogin), "import", "not_a_login"),
            (
                wrap(TransitionError::UnresolvedCandidate),
                "rotation",
                "unresolved_candidate",
            ),
        ];
        for (e, module, code) in cases {
            assert_eq!((e.module(), e.code()), (module, code), "{e:?}");
        }
    }

    #[test]
    fn question_mark_converts() {
        fn f() -> Result<()> {
            Err(ManifestError::Fork)?;
            Ok(())
        }
        assert_eq!(f(), Err(Error::Manifest(ManifestError::Fork)));
    }
}
