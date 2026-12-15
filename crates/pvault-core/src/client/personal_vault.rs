//! Which vault is the account's personal vault (the one whose `vault_settings` holds the
//! `hibp_decoy_key`, api.md §7.1 CR-9, and the default vault of the Phase 6 queue and health
//! views). Nothing signed names it: the signed account head lists vaults by their random ids, and
//! the name sits in a settings item any writer of the vault chooses (review P4B-5). So the rule is
//! (choice made, owner to confirm, PHASE6-IPC §6):
//!
//! The daemon's Keyring vault (D63/D64: an owned vault whose canonical `vault_settings` title is
//! exactly [`KEYRING_VAULT_NAME`]) is never picked by its name alone (orchestrator 2026-11-18, owner
//! bug: an account from before Phase 6 had the sign-up vault without an `hibp_decoy_key` next to the
//! Keyring vault, so nothing could be picked and neither the theme nor the HIBP check could start;
//! owner to confirm). The title sits in an AEAD-encrypted item covered by the vault manifest, so the
//! server can't forge or change it; any writer of the vault can (today only this account's devices;
//! with sharing, OPEN-DM-1, a co-writer too), and the account head doesn't sign it (residual, as for
//! every vault name). Among the vaults where this account's role is `owner`:
//!
//! 1. the one that already holds an `hibp_decoy_key`, the Keyring vault included (the lowest id if
//!    several do): the key is set once per account (CR-9), so it outranks the name, and the HIBP
//!    check keeps working whatever a vault is called;
//! 2. else the only one that isn't the Keyring vault;
//! 3. otherwise [`PersonalVaultError::VaultChoiceRequired`] (the caller asks the owner), or
//!    [`PersonalVaultError::NoOwnedVault`] when no owned vault is left.
//!
//! [`ensure_hibp_decoy_key`](Client::ensure_hibp_decoy_key) refuses to create a key while another
//! owned vault holds one (`hibp_decoy_key_elsewhere`), so a vault whose title changed can't get a
//! second key.

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::transport::Transport;
use crate::encoding::VaultId;

/// The name of the vault the Linux daemon serves the Secret Service from and keeps its own records
/// in (D63, D64). The daemon creates it with this name; it is never a new item's default vault, and
/// the personal vault only if it already holds the account's `hibp_decoy_key` (module docs).
pub const KEYRING_VAULT_NAME: &str = "Keyring";

/// Why the personal vault can't be picked.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum PersonalVaultError {
    /// The account owns no vault (or isn't synced yet).
    #[error("the account owns no vault")]
    NoOwnedVault,
    /// Several owned vaults and none (or no single rule) picks one: ask the owner.
    #[error("more than one owned vault: choose one")]
    VaultChoiceRequired,
    /// Reading a vault failed.
    #[error(transparent)]
    Client(#[from] Error),
}

impl PersonalVaultError {
    /// Stable snake_case code (`no_owned_vault`, `vault_choice_required`, or the client error's).
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoOwnedVault => "no_owned_vault",
            Self::VaultChoiceRequired => "vault_choice_required",
            Self::Client(e) => e.code(),
        }
    }
}

impl From<PersonalVaultError> for Error {
    /// The same code as a client error ([`Error::NoOwnedVault`], [`Error::VaultChoiceRequired`]).
    fn from(e: PersonalVaultError) -> Self {
        match e {
            PersonalVaultError::NoOwnedVault => Self::NoOwnedVault,
            PersonalVaultError::VaultChoiceRequired => Self::VaultChoiceRequired,
            PersonalVaultError::Client(e) => e,
        }
    }
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// The personal vault (module docs): the owned vault holding the `hibp_decoy_key` (Keyring
    /// included, lowest id), else the only owned vault other than the Keyring vault, else
    /// [`PersonalVaultError::VaultChoiceRequired`].
    pub fn personal_vault_id(&self) -> std::result::Result<VaultId, PersonalVaultError> {
        let owned = self.owned_vault_ids()?;
        for v in &owned {
            if self.hibp_decoy_key(v)?.is_some() {
                return Ok(*v);
            }
        }
        let not_keyring = self.default_vault_candidates(owned)?;
        match not_keyring.as_slice() {
            [only] => Ok(*only),
            [] => Err(PersonalVaultError::NoOwnedVault),
            _ => Err(PersonalVaultError::VaultChoiceRequired),
        }
    }

    /// The vaults where this account's role is `owner`, lowest id first.
    pub(crate) fn owned_vault_ids(&self) -> Result<Vec<VaultId>> {
        let mut owned = Vec::new();
        for v in self.vault_ids() {
            if self.vault(&v)?.role == "owner" {
                owned.push(v);
            }
        }
        owned.sort();
        Ok(owned)
    }
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// Whether `vault_id` is the daemon's Keyring vault (D63/D64): owned by this account, and its
    /// `vault_settings` item (the canonical one, data-model §2.9) is titled exactly
    /// [`KEYRING_VAULT_NAME`].
    ///
    /// D73 (data-model §19.2): any Keyring vault, the per-device, shared and legacy ones alike
    /// ([`keyring_role`](Self::keyring_role) is `Some`).
    pub fn is_keyring_vault(&self, vault_id: &VaultId) -> Result<bool> {
        Ok(self.keyring_role(vault_id)?.is_some())
    }

    /// `vaults` without the daemon's Keyring vault, order kept: the candidates for a new item's
    /// default vault when none is named (logins, passkeys; review P4B-5: the default is the only
    /// candidate, else the owner picks). The Keyring vault stays selectable when named.
    pub fn default_vault_candidates(
        &self,
        vaults: impl IntoIterator<Item = VaultId>,
    ) -> Result<Vec<VaultId>> {
        let mut out = Vec::new();
        for v in vaults {
            if !self.is_keyring_vault(&v)? {
                out.push(v);
            }
        }
        Ok(out)
    }
}
