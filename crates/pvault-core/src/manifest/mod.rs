//! Signed account and vault manifests, record hashes, high-water marks, epochs and restore
//! (crypto.md §5).
//!
//! - [`record_hash`]: the item record hash a [`VaultManifest`] lists (§5.1).
//! - [`AccountManifestBody`] / [`AccountManifest`]: the account chain, kinds 0x00 normal, 0x01 key
//!   transition (dual-signed, §5.4) and 0x02 restore (§5.5). Build a body, then
//!   [`sign_account_manifest`] or [`sign_key_transition`]; parse served bytes with
//!   [`AccountManifest::decode`].
//! - [`VaultManifestBody`] / [`VaultManifest`]: one chain per vault, [`sign_vault_manifest`].
//! - [`VerifierState`]: what a device remembers between syncs (HWMs, `epoch_keys`, checkpoints, D31).
//!   A plain serialisable struct with a `version` ([`VerifierState::encode`] / [`VerifierState::decode`],
//!   policy in [`crate::persist`]); this module does no I/O. The platform persists it, and only after a
//!   whole sync verified: persist the state a verification returns, never a partial one.
//! - Verification, pure functions over the state and the served bytes: [`verify_sync`] runs the whole
//!   read rule of §5.1 (account chain, head binding, vault list, grants, every vault chain, items);
//!   [`verify_account_chain`], [`verify_vault_chain`], [`check_account_head`], [`check_grant`] and
//!   [`check_vault_items`] are its steps. [`verify_heads`] is for a device's own rescue copy, which has
//!   no chains.
//! - Chain unavailable (§5.6): [`vault_reanchor_point`] after a vault 410, [`manual_vault_reanchor`]
//!   for the owner-confirmed path. The account chain has no re-anchor. The automatic checkpoint
//!   re-anchor of a vault this device already holds a HWM for is allowed only once its last verified
//!   sync is older than [`VAULT_RETENTION_MS`], and then raises [`ChainEvent::VaultForkSuspect`].
//! - Grants (§3.3): [`VerifiedGrant`], obtainable only from a verified head
//!   ([`SyncOutcome::grant`], [`AccountChainOutcome::grant`]), is what
//!   [`open_vault_key_grant`](crate::keys::open_vault_key_grant) requires.
//! - Restore (§5.5): [`prepare_restore`] on the owner's device plans the kind 0x02 manifest.
//!
//! Signatures are Ed25519 (RFC 8032), verified through [`crate::sig`]: canonical `A`, `S` and `R`, no
//! small-order `R` or public key. Signing takes the [`UserSignKp`](crate::keys::UserSignKp); the head is
//! bound to the bundle's [`UserPublicKeys`](crate::keys::UserPublicKeys) and the login
//! [`KdfParams`](crate::kdf::KdfParams) ([`HeadBinding`]); item records come from
//! [`SealedItem::record`](crate::envelope::SealedItem::record). Public keys inside the signed bodies
//! are bytes, as on the wire. Nothing here draws randomness (Ed25519 signing is deterministic).
//!
//! Owner: manifest module agent (Phase 1).

mod account;
mod record;
mod restore;
mod sig;
mod state;
mod vault;
mod verify;

pub use account::{
    AccountManifest, AccountManifestBody, AccountManifestKind, AccountVaultEntry, BundleBlobs,
    sign_account_manifest, sign_key_transition,
};
pub use record::{ItemRecordRef, record_hash};
pub use restore::{
    ManualReanchorConfirmation, ReanchorEvent, RestorePlan, manual_vault_reanchor, prepare_restore,
};
pub use state::{
    ChainPoint, RestoreNotice, VERIFIER_STATE_VERSION, VaultVerifierState, VerifierState,
};
pub use vault::{VaultItemEntry, VaultManifest, VaultManifestBody, sign_vault_manifest};
pub use verify::{
    AccountChainOutcome, ChainEvent, HeadBinding, HeadKeys, SyncInput, SyncOutcome,
    VaultChainOutcome, VaultSyncInput, VerifiedGrant, check_account_head, check_grant,
    check_vault_items, vault_reanchor_point, verify_account_chain, verify_heads, verify_sync,
    verify_vault_chain,
};

use crate::encoding::EncodingError;

/// The word the owner types to confirm a restore (crypto.md §5.5 step 1).
pub const RESTORE_CONFIRMATION_WORD: &str = "RESTORE";

/// How long an honest server keeps a vault chain back to a device's vault HWM after it last saw the
/// device: 180 days (crypto.md §5.6, api.md §5.2 "Retention", data-model.md §5.2). Inside this window a
/// missing vault link or a `410` can only come from a misbehaving server, so the automatic checkpoint
/// re-anchor is refused (`chain_unavailable`).
pub const VAULT_RETENTION_MS: u64 = 180 * 24 * 60 * 60 * 1000;

/// A manifest failed to build, parse or verify. Every variant is fail-closed: the caller locks and
/// alerts (api.md §5.2: `rollback_detected`, `fork_detected`, `manifest_invalid` are client-side
/// conditions). [`code`](Self::code) gives the stable string used in the test vectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    /// The bytes don't follow the encoding (truncated, trailing bytes, wrong tag or format byte, …).
    #[error("manifest encoding: {0}")]
    Encoding(EncodingError),
    /// A field combination the format forbids (unknown kind, seq 0, `abandoned_*` on a non-restore
    /// manifest, `user_key_epoch`, `signer_epoch`, `recovery_gen` or `vault_key_epoch` 0, a checkpoint
    /// with seq 0 but a hash, …).
    #[error("malformed manifest: {0}")]
    Malformed(&'static str),
    /// A signature (the main `sig`) didn't verify under `verify_strict`.
    #[error("manifest signature invalid")]
    BadSignature,
    /// A key transition's `sig_prev` didn't verify with the current epoch's key (§5.4).
    #[error("key transition: signature by the previous epoch key invalid")]
    BadPrevSignature,
    /// A manifest's `account_id` or `vault_id` isn't the one being verified.
    #[error("manifest belongs to another account or vault")]
    WrongChain,
    /// The body's `user_ed25519_pk` isn't the key of its epoch, or a signing seed doesn't match it.
    #[error("public key does not match the epoch key")]
    KeyMismatch,
    /// A manifest is signed for an epoch older than the current one (and, for a vault manifest, at or
    /// beyond the transition checkpoint, §5.1 rule 2 / §5.4).
    #[error("manifest from a rotated-out epoch")]
    StaleEpoch,
    /// An epoch change other than a dual-signed +1 transition (§5.4).
    #[error("epoch change without a valid key transition")]
    EpochMismatch,
    /// A key transition skips an epoch (`user_key_epoch` > current + 1).
    #[error("key transition skips an epoch")]
    EpochJump,
    /// A vault manifest's `signer_epoch` isn't known to this device or is newer than current.
    #[error("unknown signer epoch")]
    UnknownEpoch,
    /// `signer_epoch` decreased along a vault chain.
    #[error("signer epoch decreased along the chain")]
    EpochDecreased,
    /// A vault's `vault_key_epoch` decreased along the account chain's entries or along the vault
    /// chain (§5.7; orchestrator 2026-11-22, audit run 1 / crypto §9).
    #[error("vault key epoch decreased along the chain")]
    VaultKeyEpochDecreased,
    /// A vault's verified head names another `vault_key_epoch` than the verified account head's
    /// entry for it (§5.7; orchestrator 2026-11-22, audit run 1 / crypto §9).
    #[error("vault head and account entry disagree on the vault key epoch")]
    VaultEpochMismatch,
    /// A learned epoch key differs from the one already remembered for that epoch.
    #[error("conflicting key for a known epoch")]
    EpochKeyConflict,
    /// A key transition or restore lacks a checkpoint for one of its vaults (§5.4, §5.5).
    #[error("key transition or restore without a checkpoint for every vault")]
    MissingCheckpoint,
    /// The served state is older than this device's HWM (or than a signed checkpoint).
    #[error("rollback: served state is older than this device has seen")]
    Rollback,
    /// The served chain doesn't extend this device's HWM: same seq, other hash, or a branch.
    #[error("fork: served chain does not extend this device's history")]
    Fork,
    /// A link of the chain is missing (§5.6). For the account chain this is final: no re-anchor.
    #[error("chain has a gap")]
    ChainGap,
    /// A vault chain is unavailable and the automatic re-anchor doesn't apply (§5.6): no account-chain
    /// checkpoint at or above the HWM, or this device verified the vault within
    /// [`VAULT_RETENTION_MS`], so an honest server still holds the chain from its HWM. Only the manual
    /// re-anchor is left.
    #[error("chain unavailable and no automatic re-anchor allowed")]
    ChainUnavailable,
    /// The last manifest of the chain isn't the served head.
    #[error("chain does not end at the served head")]
    HeadMismatch,
    /// A vault chain passes a checkpoint seq with another hash, or two signed checkpoints disagree.
    #[error("vault chain disagrees with a signed checkpoint")]
    CheckpointMismatch,
    /// `SHA-256(bundle_kek)` or `SHA-256(bundle_recovery)` isn't the head's `bundle_*_hash` (CR-8).
    #[error("bundle hash mismatch")]
    BundleHashMismatch,
    /// The keys derived from the decrypted bundle aren't the head's public keys (§3.1).
    #[error("head public keys differ from the bundle's")]
    HeadKeyMismatch,
    /// The head's `KdfParams` aren't the record used to log in (§2.3, `kdf_mismatch`).
    #[error("head KdfParams differ from the login record")]
    KdfMismatch,
    /// `SHA-256(grant)` isn't the `grant_hash` in the verified account head (§3.3).
    #[error("vault grant hash mismatch")]
    GrantHashMismatch,
    /// The server served a vault the verified account head doesn't list.
    #[error("vault not listed in the account manifest")]
    VaultUnlisted,
    /// A vault the verified account head lists wasn't served.
    #[error("listed vault missing")]
    VaultMissing,
    /// An item the vault head lists is missing (§5.1 rule 4).
    #[error("listed item missing")]
    ItemMissing,
    /// An item the vault head doesn't list was served (§5.1 rule 4).
    #[error("item not listed in the vault manifest")]
    ItemUnlisted,
    /// An item record's revision isn't the listed one (an older or newer revision).
    #[error("item revision differs from the manifest")]
    ItemRevisionMismatch,
    /// An item record doesn't hash to the listed `record_hash`.
    #[error("item record hash mismatch")]
    ItemHashMismatch,
    /// An item record belongs to another vault.
    #[error("item record from another vault")]
    ItemVaultMismatch,
    /// The same item was served twice.
    #[error("item served twice")]
    DuplicateItem,
    /// A restore manifest isn't signed by the current epoch's key this device knows (§5.5 step 3).
    #[error("restore not signed by the current epoch key")]
    RestoreUnknownEpoch,
    /// A restore's `abandoned_seq` is below this device's HWM (§5.5 step 3).
    #[error("restore abandons less than this device has seen")]
    RestoreBelowHwm,
    /// A restore manifest this device already passed, or an older one, was served again.
    #[error("restore manifest replayed")]
    RestoreReplayed,
    /// The restored chain extends this device's HWM: nothing to restore.
    #[error("restore not needed")]
    RestoreNotNeeded,
    /// The owner didn't type the confirmation word.
    #[error("restore not confirmed")]
    RestoreNotConfirmed,
    /// Manual re-anchor refused: the served head is older than the HWM, or the MP check failed.
    #[error("manual re-anchor refused")]
    ReanchorRefused,
    /// The function was given a manifest of the wrong kind.
    #[error("wrong manifest kind for this operation")]
    WrongKind,
    /// `recovery_gen` decreased along the account chain (§3.3: it only grows).
    #[error("recovery_gen decreased along the account chain")]
    RecoveryGenDecreased,
    /// A key transition (kind 0x01) didn't set `recovery_gen` to the previous one + 1 (§5.4, §9: every
    /// user key rotation makes a new `RecoveryKey`, CR-3).
    #[error("key transition without a new recovery_gen")]
    RecoveryGenNotBumped,
}

impl ManifestError {
    /// Stable error code, as written in the test vectors' `"error"` field.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Encoding(EncodingError::Unsorted) => "unsorted",
            Self::Encoding(EncodingError::Duplicate) => "duplicate",
            Self::Encoding(_) | Self::Malformed(_) => "malformed",
            Self::BadSignature => "bad_signature",
            Self::BadPrevSignature => "bad_prev_signature",
            Self::WrongChain => "wrong_chain",
            Self::KeyMismatch => "key_mismatch",
            Self::StaleEpoch => "stale_epoch",
            Self::EpochMismatch => "epoch_mismatch",
            Self::EpochJump => "epoch_jump",
            Self::UnknownEpoch => "unknown_epoch",
            Self::EpochDecreased => "epoch_decreased",
            Self::VaultKeyEpochDecreased => "vault_key_epoch_decreased",
            Self::VaultEpochMismatch => "vault_epoch_mismatch",
            Self::EpochKeyConflict => "epoch_key_conflict",
            Self::MissingCheckpoint => "missing_checkpoint",
            Self::Rollback => "rollback",
            Self::Fork => "fork",
            Self::ChainGap => "chain_gap",
            Self::ChainUnavailable => "chain_unavailable",
            Self::HeadMismatch => "head_mismatch",
            Self::CheckpointMismatch => "checkpoint_mismatch",
            Self::BundleHashMismatch => "bundle_hash_mismatch",
            Self::HeadKeyMismatch => "head_key_mismatch",
            Self::KdfMismatch => "kdf_mismatch",
            Self::GrantHashMismatch => "grant_hash_mismatch",
            Self::VaultUnlisted => "vault_unlisted",
            Self::VaultMissing => "vault_missing",
            Self::ItemMissing => "item_missing",
            Self::ItemUnlisted => "item_unlisted",
            Self::ItemRevisionMismatch => "item_revision_mismatch",
            Self::ItemHashMismatch => "item_hash_mismatch",
            Self::ItemVaultMismatch => "item_vault_mismatch",
            Self::DuplicateItem => "duplicate_item",
            Self::RestoreUnknownEpoch => "restore_unknown_epoch",
            Self::RestoreBelowHwm => "restore_below_hwm",
            Self::RestoreReplayed => "restore_replayed",
            Self::RestoreNotNeeded => "restore_not_needed",
            Self::RestoreNotConfirmed => "restore_not_confirmed",
            Self::ReanchorRefused => "reanchor_refused",
            Self::WrongKind => "wrong_kind",
            Self::RecoveryGenDecreased => "recovery_gen_decreased",
            Self::RecoveryGenNotBumped => "recovery_gen_not_bumped",
        }
    }
}

impl From<EncodingError> for ManifestError {
    fn from(e: EncodingError) -> Self {
        Self::Encoding(e)
    }
}

/// `SHA-256(bytes)`: manifest hashes, `grant_hash`, `bundle_*_hash` (§5.1).
fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

/// The all-zero hash: `prev_hash` of seq 1, and an absent checkpoint or `abandoned_*`.
const ZERO_HASH: [u8; 32] = [0; 32];

#[cfg(test)]
mod tests;
