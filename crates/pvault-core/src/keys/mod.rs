//! User key pairs and the user key bundle: X-Wing `UserKP`, Ed25519 `UserSignKP`,
//! `bundle_kek`/`bundle_recovery`, HPKE vault-key grants (crypto.md §3). Owner: its Phase 1 module
//! agent.
//!
//! - [`UserKp`] (X-Wing, D35) and [`UserSignKp`] (Ed25519), both made from a 32 B seed drawn from the
//!   core RNG (§3.1). Their public halves are [`UserKemPublicKey`] and [`UserPublicKeys`].
//! - [`UserKeyBundle`]: the 65 B plaintext `fmt ‖ xwing_seed ‖ ed25519_seed` and its two wrapped
//!   copies, `bundle_kek` under `KEK` ([`BundleKekAd`]) and `bundle_recovery` under `RecoveryWrapKey`
//!   ([`BundleRecoveryAd`]), each XChaCha20-Poly1305 with a 105 B blob (§3.2).
//! - [`VaultKey`] and its grants: HPKE base mode, suite X-Wing / HKDF-SHA256 / ChaCha20Poly1305
//!   ([`seal_vault_key_grant`], [`open_vault_key_grant`], [`GrantContext`], [`VaultKeyGrant`], §3.3).
//!
//! The `KEK` ([`Kek`](crate::kdf::Kek)), `RecoveryWrapKey` ([`RecoveryWrapKey`](crate::kdf::RecoveryWrapKey))
//! and [`KdfParams`](crate::kdf::KdfParams) come from the kdf module; [`VaultKey`] goes on to the envelope
//! module, which wraps each `ItemKey` under it.
//!
//! Every fallible operation returns [`KeysError`]; [`KeysError::code`] gives the stable code used in
//! the test vectors (`tests/vectors/bundle.json`, `tests/vectors/hpke.json`).

mod bundle;
mod grant;
mod user_kp;

pub use bundle::{
    BUNDLE_BLOB_LEN, BUNDLE_PLAINTEXT_LEN, BundleKekAd, BundleRecoveryAd, UserKeyBundle,
};
pub use grant::{
    GRANT_AEAD_ID, GRANT_KDF_ID, GRANT_KEM_ID, GRANT_LEN, GrantContext, VaultKey, VaultKeyGrant,
    open_vault_key_grant, seal_vault_key_grant,
};
pub(crate) use grant::{open_into as hpke_open_into, seal_into as hpke_seal_into};
pub use user_kp::{
    UserKemPublicKey, UserKp, UserPublicKeys, UserSignKp, XWING_ENC_LEN, XWING_PK_LEN,
    XWING_SEED_LEN,
};

#[cfg(any(test, feature = "test-vectors"))]
#[doc(hidden)]
pub use grant::kat;

use crate::rng::RngError;

/// Why a key operation failed. Messages never contain key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeysError {
    /// The RNG failed; nothing was produced.
    #[error(transparent)]
    Rng(#[from] RngError),
    /// `user_key_epoch`, `recovery_gen` or a grant's `vault_key_epoch` was 0; all start at 1 (crypto.md
    /// §3.2, §3.3, api.md sign-up).
    #[error("epoch or generation must be at least 1")]
    InvalidEpoch,
    /// A wrapped bundle isn't 105 B.
    #[error("wrapped user key bundle has the wrong length")]
    BundleMalformed,
    /// A wrapped bundle didn't authenticate: wrong key, or a different `account_id`, epoch,
    /// `KdfParams` or `recovery_gen` in the AD, or a modified blob.
    #[error("wrapped user key bundle failed to open")]
    BundleOpenFailed,
    /// The bundle plaintext's format byte isn't `0x01`.
    #[error("unsupported bundle format byte {0:#04x}")]
    UnsupportedFormat(u8),
    /// An X-Wing public key has the wrong length or fails the ML-KEM-768 encapsulation key check
    /// (FIPS 203 §7.2).
    #[error("invalid X-Wing public key")]
    PublicKeyInvalid,
    /// The X25519 part of a public key or encapsulation is a small-order point, which makes the
    /// X25519 shared secret all-zero (RFC 9180 §7.1.4, applied to X-Wing's X25519 component).
    #[error("X25519 component is a small-order point")]
    X25519LowOrder,
    /// Public keys recomputed from the bundle don't match the verified `AccountManifest` (§3.1):
    /// lock and alert.
    #[error("user public keys don't match the verified account manifest")]
    PublicKeyMismatch,
    /// A grant isn't 1168 B.
    #[error("vault key grant has the wrong length")]
    GrantMalformed,
    /// A grant's SHA-256 isn't the `grant_hash` of the verified manifest (§3.3).
    #[error("vault key grant doesn't match the verified manifest's grant hash")]
    GrantHashMismatch,
    /// The [`GrantContext`] names another vault or `vault_key_epoch` than the verified manifest entry
    /// the grant is opened against (§3.3).
    #[error("grant context differs from the verified manifest entry")]
    GrantContextMismatch,
    /// A grant didn't open: wrong recipient key, wrong `vault_id`, recipient or `vault_key_epoch`, or
    /// a modified grant.
    #[error("vault key grant failed to open")]
    GrantOpenFailed,
    /// The HPKE or AEAD implementation refused to encrypt (not expected for valid inputs).
    #[error("encryption failed")]
    SealFailed,
}

impl KeysError {
    /// Stable error code, as used in the test vectors' `"error"` field.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Rng(_) => "rng_failed",
            Self::InvalidEpoch => "invalid_epoch",
            Self::BundleMalformed => "bundle_malformed",
            Self::BundleOpenFailed => "bundle_open_failed",
            Self::UnsupportedFormat(_) => "unsupported_format",
            Self::PublicKeyInvalid => "public_key_invalid",
            Self::X25519LowOrder => "x25519_low_order",
            Self::PublicKeyMismatch => "public_key_mismatch",
            Self::GrantMalformed => "grant_malformed",
            Self::GrantHashMismatch => "grant_hash_mismatch",
            Self::GrantContextMismatch => "grant_context_mismatch",
            Self::GrantOpenFailed => "grant_open_failed",
            Self::SealFailed => "seal_failed",
        }
    }
}
