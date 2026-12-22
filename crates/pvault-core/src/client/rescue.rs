//! The rescue reader (D119): opens an account from a server backup, without the server.
//!
//! The caller (`pvault-rescue`) reads the rows of the backup's database into a [`RescueSnapshot`];
//! nothing in it is trusted. [`RescueSnapshot::unlock`] opens the user key bundle with the `MP` or the
//! recovery kit, then [`RescueSnapshot::open`] runs the same checks as a fresh device's first sync
//! (crypto §5.1, [`verify_sync`]): the whole account chain, the head bound to that bundle, every grant,
//! vault chain and item record. What comes out is read-only and lives in RAM; there is no transport,
//! no device key and nothing to write with.
//!
//! **What the checks can't say:** a backup has no counterpart of a device's HWM, so an old copy, or an
//! old copy passed off as a new one, verifies. [`RescuedAccount::last_change_ms`] is the newest
//! signed time in the copy; show it.

use std::collections::BTreeMap;

use super::error::{Error, Result};
use super::state::{Record, VaultView};
use super::sync::{Fetched, Fetched1, open_details, open_overview, open_vaults};
use super::wire::AccountState;
use crate::encoding::{AccountId, ItemId, VaultId};
use crate::kdf::{KdfParams, RecoveryKey, check_prelogin, derive_auth_key_and_kek};
use crate::keys::{BundleKekAd, BundleRecoveryAd, UserKeyBundle};
use crate::manifest::{
    AccountManifest, AccountManifestKind, HeadKeys, VaultManifest, VerifierState,
    verify_account_chain, verify_sync,
};
use crate::model::{Details, Overview, OverviewBody, canonical_vault_settings};
use crate::secret::SecretString;

/// One vault of a backup, as stored.
#[derive(Debug, Clone)]
pub struct RescueVault {
    /// Vault.
    pub id: VaultId,
    /// The account's role.
    pub role: String,
    /// The account's grant.
    pub grant: Vec<u8>,
    /// Every stored manifest, ascending; the last one is the head. The server prunes old ones, so it
    /// may start after seq 1.
    pub manifests: Vec<Vec<u8>>,
    /// Every live item.
    pub records: Vec<Record>,
}

/// One account of a backup, as stored. Ciphertext and signed manifests; nothing is verified yet.
#[derive(Debug, Clone)]
pub struct RescueSnapshot {
    /// The account name.
    pub username: String,
    /// The account.
    pub account_id: AccountId,
    /// Stored `KdfParams` (checked before Argon2id runs).
    pub kdf_params: Vec<u8>,
    /// Stored user key epoch.
    pub user_key_epoch: u32,
    /// Stored recovery generation.
    pub recovery_gen: u32,
    /// The bundle under the `KEK`.
    pub bundle_kek: Vec<u8>,
    /// The bundle under the recovery kit.
    pub bundle_recovery: Vec<u8>,
    /// Every account manifest, ascending from seq 1; the last one is the head.
    pub manifests: Vec<Vec<u8>>,
    /// The vaults the account has a grant for.
    pub vaults: Vec<RescueVault>,
}

/// What opens a backup.
pub enum RescueFactor<'a> {
    /// The master password at the time of the backup.
    MasterPassword(&'a SecretString),
    /// The recovery kit as printed, of the kit generation in the backup.
    Kit(&'a str),
}

/// The opened user key bundle, for [`RescueSnapshot::open`].
pub struct RescueKey {
    bundle: UserKeyBundle,
    /// Set when the `MP` opened it: the head must name these parameters.
    kdf: Option<KdfParams>,
}

impl core::fmt::Debug for RescueKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RescueKey(..)")
    }
}

impl RescueSnapshot {
    /// Opens the user key bundle. Runs Argon2id for the `MP` (seconds; use a blocking thread), after
    /// the checks every pre-login runs on the stored `KdfParams`. A wrong `MP` or kit, or a damaged
    /// bundle, is `bundle_open_failed`; a mistyped kit is a `recovery_*` code.
    pub fn unlock(&self, factor: &RescueFactor<'_>) -> Result<RescueKey> {
        match factor {
            RescueFactor::MasterPassword(mp) => {
                let params = check_prelogin(&self.account_id, &self.kdf_params, None)?.params;
                let (_, kek) = derive_auth_key_and_kek(mp, &params)?;
                let kdf = *params.params();
                let bundle = UserKeyBundle::open_kek(
                    &self.bundle_kek,
                    &kek,
                    &BundleKekAd {
                        account_id: self.account_id,
                        user_key_epoch: self.user_key_epoch,
                        kdf_params: kdf,
                    },
                )?;
                Ok(RescueKey {
                    bundle,
                    kdf: Some(kdf),
                })
            }
            RescueFactor::Kit(typed) => {
                let kit = RecoveryKey::parse_printed(typed)?;
                let bundle = UserKeyBundle::open_recovery(
                    &self.bundle_recovery,
                    &kit.wrap_key(&self.account_id, self.recovery_gen),
                    &BundleRecoveryAd {
                        account_id: self.account_id,
                        user_key_epoch: self.user_key_epoch,
                        recovery_gen: self.recovery_gen,
                    },
                )?;
                Ok(RescueKey { bundle, kdf: None })
            }
        }
    }

    /// Verifies everything as a fresh device would and opens the vaults. All or nothing: one record
    /// that doesn't match its manifest refuses the copy.
    pub fn open(self, key: RescueKey, now_ms: u64) -> Result<RescuedAccount> {
        let state = VerifierState::new(self.account_id);
        let anchors = self.anchors(&state)?;
        let mut vaults = Vec::with_capacity(self.vaults.len());
        for v in self.vaults {
            let after = anchors.get(&v.id).copied().unwrap_or(0);
            let head = v
                .manifests
                .last()
                .cloned()
                .ok_or(Error::Protocol("vault without manifests"))?;
            let mut chain = Vec::new();
            for m in v.manifests {
                if VaultManifest::decode(&m)?.body().seq > after {
                    chain.push(m);
                }
            }
            let mut records = BTreeMap::new();
            for r in v.records {
                if r.vault_id != v.id {
                    return Err(Error::Protocol("item of another vault"));
                }
                if records.insert(r.item_id, r).is_some() {
                    return Err(Error::Protocol("item stored twice"));
                }
            }
            vaults.push(Fetched1 {
                id: v.id,
                role: v.role,
                grant: v.grant,
                chain,
                head,
                records,
            });
        }
        let head = self
            .manifests
            .last()
            .cloned()
            .ok_or(Error::Protocol("account without manifests"))?;
        let fetched = Fetched {
            chain: self.manifests,
            head,
            user_key_epoch: self.user_key_epoch,
            bundle_kek: self.bundle_kek,
            bundle_recovery: self.bundle_recovery,
            vaults,
            // Server-side facts a reader has no use for.
            state: AccountState::Active,
            mp_max_age_s: 0,
            recovery: None,
            events: Vec::new(),
            security_key_count: 0,
        };
        let pks = key.bundle.public_keys();
        let out = fetched.with_input(HeadKeys::from(&pks), key.kdf.as_ref(), now_ms, |i| {
            verify_sync(&state, i)
        })?;
        let vaults = open_vaults(self.account_id, &key.bundle, fetched.vaults, &out)?;
        let last_change_ms = out
            .vault_heads
            .values()
            .map(|h| h.body().created_at_ms)
            .chain([out.account_head.body().created_at_ms])
            .max()
            .unwrap_or(0);
        Ok(RescuedAccount {
            username: self.username,
            account_id: self.account_id,
            last_change_ms,
            vaults,
        })
    }

    /// Where each vault's chain starts for a device that has seen nothing: after the checkpoint of
    /// the newest restore (crypto §5.5), else after the newest checkpoint of the verified account
    /// chain (§5.6), as the client's own sync does. Vaults without one start at seq 1.
    fn anchors(&self, state: &VerifierState) -> Result<BTreeMap<VaultId, u64>> {
        let refs: Vec<&[u8]> = self.manifests.iter().map(Vec::as_slice).collect();
        let head = *refs
            .last()
            .ok_or(Error::Protocol("account without manifests"))?;
        let verified = verify_account_chain(state, &refs, head)?;
        let mut restore = None;
        for m in &refs {
            let m = AccountManifest::decode(m)?;
            if m.body().kind == AccountManifestKind::Restore {
                restore = Some(m);
            }
        }
        Ok(match restore {
            Some(r) => r
                .body()
                .vaults
                .iter()
                .filter_map(|v| v.checkpoint.map(|c| (v.vault_id, c.seq)))
                .collect(),
            None => verified
                .state
                .vaults
                .iter()
                .filter_map(|(id, v)| v.checkpoint.map(|c| (*id, c.seq)))
                .collect(),
        })
    }
}

/// An account opened from a backup: read-only, in RAM.
#[derive(Debug)]
pub struct RescuedAccount {
    username: String,
    account_id: AccountId,
    last_change_ms: u64,
    vaults: BTreeMap<VaultId, VaultView>,
}

impl RescuedAccount {
    /// The account name (from the backup's database, not signed).
    pub fn username(&self) -> &str {
        &self.username
    }

    /// The account.
    pub fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// The newest time in the signed heads (ms, the writing device's clock): the last change this
    /// copy holds. A newer copy may exist.
    pub fn last_change_ms(&self) -> u64 {
        self.last_change_ms
    }

    /// The vaults.
    pub fn vault_ids(&self) -> impl Iterator<Item = VaultId> + '_ {
        self.vaults.keys().copied()
    }

    /// The vault's name: the title of its canonical `vault_settings` item, if it has one.
    pub fn vault_name(&self, vault_id: &VaultId) -> Result<Option<String>> {
        let mut settings: Vec<_> = self
            .overviews(vault_id)?
            .into_iter()
            .filter(|(_, _, ov)| matches!(ov.body, OverviewBody::VaultSettings(_)))
            .map(|(id, _, ov)| (id, ov.common))
            .collect();
        let id = canonical_vault_settings(settings.iter().map(|(id, c)| (*id, c)));
        let at = settings.iter().position(|(i, _)| Some(*i) == id);
        Ok(at.map(|i| settings.swap_remove(i).1.title))
    }

    /// Every item's id, revision and overview.
    pub fn overviews(&self, vault_id: &VaultId) -> Result<Vec<(ItemId, u64, Overview)>> {
        let v = self.vaults.get(vault_id).ok_or(Error::UnknownVault)?;
        v.records
            .values()
            .map(|r| Ok((r.item_id, r.revision, open_overview(v, r)?)))
            .collect()
    }

    /// One item, both parts (details decrypted on demand).
    pub fn item(&self, vault_id: &VaultId, item_id: &ItemId) -> Result<(Overview, Details)> {
        let v = self.vaults.get(vault_id).ok_or(Error::UnknownVault)?;
        let r = v.records.get(item_id).ok_or(Error::UnknownItem)?;
        Ok((open_overview(v, r)?, open_details(v, r)?))
    }
}
