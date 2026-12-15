//! D73 (owner 2026-11-24, data-model §19): one Keyring vault per Linux device, plus one shared one.
//!
//! A vault's `vault_settings` overview may carry a `keyring` value: `{device: id}` (that device's
//! own Keyring vault) or `"shared"`. It is set once, at creation or by the one-time claim of the
//! pre-D73 vault titled exactly [`KEYRING_VAULT_NAME`] (the `Legacy` role), and a merge never changes
//! it. The title is display only (`"Keyring – <device name>"`).
//!
//! The daemon of device D exposes over the Secret Service only D's own vault and the shared vault
//! (TM-R21 as changed by D73); [`Client::keyring_layout`] picks them.

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::items::{CommitReport, ItemEdit};
use super::personal_vault::KEYRING_VAULT_NAME;
use super::sync::open_overview;
use super::transport::Transport;
use crate::encoding::{DeviceId, ItemId, VaultId};
use crate::model::{KeyringBinding, Overview, OverviewBody};

/// A Keyring vault's role (data-model §19.2). Only owned vaults have one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyringRole {
    /// That device's own vault (`keyring = {device: id}`).
    Device(DeviceId),
    /// The shared vault (`keyring = "shared"`).
    Shared,
    /// A `keyring` value of another shape: a Keyring vault of no device, never exposed.
    Other,
    /// No `keyring` value and the title is exactly [`KEYRING_VAULT_NAME`]: the pre-D73 vault, not
    /// claimed yet. Never exposed; no daemon creates its own vault while one exists (§19.4).
    Legacy,
}

/// Which Keyring vaults the daemon of one device uses (data-model §19.2). Ids are the lowest of
/// their role when several exist.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyringLayout {
    /// This device's own vault.
    pub own: Option<VaultId>,
    /// The shared vault.
    pub shared: Option<VaultId>,
    /// Unclaimed pre-D73 vaults.
    pub legacy: Vec<VaultId>,
    /// Every Keyring vault (any role), lowest id first: where the daemon's generation records are
    /// read from (§19.6).
    pub all: Vec<(VaultId, KeyringRole)>,
    /// Owned vaults whose settings item can't be read now (role unknown). Skipped for reads, as
    /// before D73; no own or shared vault is created while one exists (it might be that vault).
    pub unreadable: Vec<VaultId>,
}

impl KeyringLayout {
    /// The vaults the Secret Service exposes, own first (the own item wins a clash).
    pub fn exposed(&self) -> impl Iterator<Item = VaultId> + '_ {
        self.own.iter().chain(self.shared.iter()).copied()
    }

    /// Another device's own vault, if it has one.
    pub fn device_vault(&self, device: &DeviceId) -> Option<VaultId> {
        self.all.iter().find_map(|(v, r)| match r {
            KeyringRole::Device(d) if d == device => Some(*v),
            _ => None,
        })
    }
}

/// One `keyring_secret` the Secret Service exposes ([`Client::keyring_exposed`]).
#[derive(Debug, Clone)]
pub struct KeyringItem {
    /// Its vault (own or shared).
    pub vault: VaultId,
    /// Its id.
    pub id: ItemId,
    /// Its overview.
    pub overview: Overview,
    /// From the shared vault.
    pub shared: bool,
}

/// The shared Keyring vault's title (D73, orchestrator 2026-11-24): never exactly
/// [`KEYRING_VAULT_NAME`], the title clients from before D73 look for, so an old build can't adopt
/// it as its single Keyring vault.
pub const KEYRING_SHARED_VAULT_TITLE: &str = "Keyring \u{2013} shared";

/// The title of a device's own Keyring vault: `"Keyring – <device name>"` (U+2013).
pub fn keyring_vault_title(device_name: &str) -> String {
    format!("{KEYRING_VAULT_NAME} \u{2013} {device_name}")
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// The vault's Keyring role (`None`: not a Keyring vault, or not owned by this account).
    pub fn keyring_role(&self, vault_id: &VaultId) -> Result<Option<KeyringRole>> {
        let v = self.vault(vault_id)?;
        if v.role != "owner" {
            return Ok(None);
        }
        let Some(id) = self.settings_item_id(vault_id)? else {
            return Ok(None);
        };
        let r = v.records.get(&id).ok_or(Error::UnknownItem)?;
        let ov = open_overview(v, r)?;
        let OverviewBody::VaultSettings(s) = &ov.body else {
            return Ok(None);
        };
        Ok(match s.keyring_binding() {
            Some(KeyringBinding::Device(d)) => Some(KeyringRole::Device(d)),
            Some(KeyringBinding::Shared) => Some(KeyringRole::Shared),
            Some(KeyringBinding::Other) => Some(KeyringRole::Other),
            None if ov.common.title == KEYRING_VAULT_NAME => Some(KeyringRole::Legacy),
            None => None,
        })
    }

    /// The Keyring vaults as this device sees them (module docs).
    pub fn keyring_layout(&self) -> Result<KeyringLayout> {
        let me = self.device.device_id;
        let mut out = KeyringLayout::default();
        let mut ids = self.vault_ids();
        ids.sort();
        for v in ids {
            let role = match self.keyring_role(&v) {
                Ok(Some(r)) => r,
                Ok(None) => continue,
                Err(_) => {
                    out.unreadable.push(v);
                    continue;
                }
            };
            match role {
                KeyringRole::Device(d) if d == me && out.own.is_none() => out.own = Some(v),
                KeyringRole::Shared if out.shared.is_none() => out.shared = Some(v),
                KeyringRole::Legacy => out.legacy.push(v),
                _ => {}
            }
            out.all.push((v, role));
        }
        Ok(out)
    }

    /// What this device's Secret Service exposes (§19.3): the own vault's `keyring_secret` items,
    /// then the shared vault's that no own item hides (same attribute map, compared exactly; the
    /// label is ignored). Trashed items and other item types are left out.
    pub fn keyring_exposed(&self, l: &KeyringLayout) -> Result<Vec<KeyringItem>> {
        let mut out = Vec::new();
        let mut own_attrs = std::collections::BTreeSet::new();
        let vaults = l
            .own
            .iter()
            .map(|v| (*v, false))
            .chain(l.shared.iter().map(|v| (*v, true)));
        for (vault, shared) in vaults {
            for (id, ov) in self.overviews(&vault)? {
                let OverviewBody::KeyringSecret(k) = &ov.body else {
                    continue;
                };
                if ov.common.trashed_at.is_some() {
                    continue;
                }
                if shared {
                    if own_attrs.contains(&k.attributes) {
                        continue;
                    }
                } else {
                    own_attrs.insert(k.attributes.clone());
                }
                out.push(KeyringItem {
                    vault,
                    id,
                    overview: ov,
                    shared,
                });
            }
        }
        Ok(out)
    }

    /// Creates this device's own Keyring vault (`keyring = {device: this device}`, titled
    /// [`keyring_vault_title`]). Refused while this device already has one or an unclaimed legacy
    /// vault exists (§19.4: the claim would otherwise leave two).
    pub async fn create_own_keyring_vault(&mut self) -> Result<VaultId> {
        let l = self.keyring_layout()?;
        if l.own.is_some() {
            return Err(Error::Protocol(
                "this device already has its own Keyring vault",
            ));
        }
        if !l.legacy.is_empty() {
            return Err(Error::Protocol("the old Keyring vault isn't claimed yet"));
        }
        if !l.unreadable.is_empty() {
            return Err(Error::Protocol(
                "a vault can't be read now; try again after a sync",
            ));
        }
        let title = keyring_vault_title(&self.device.device_name);
        let me = self.device.device_id;
        self.create_vault_with(&title, Some(KeyringBinding::Device(me)))
            .await
    }

    /// The shared Keyring vault, created (`keyring = "shared"`) if there is none. Refused while
    /// an owned vault can't be read (it might be the shared one).
    pub async fn ensure_shared_keyring_vault(&mut self) -> Result<VaultId> {
        let l = self.keyring_layout()?;
        if let Some(v) = l.shared {
            return Ok(v);
        }
        if !l.unreadable.is_empty() {
            return Err(Error::Protocol(
                "a vault can't be read now; try again after a sync",
            ));
        }
        self.create_shared_keyring_vault().await
    }

    /// A vault's name: the title of its canonical `vault_settings` item (`None`: none yet).
    pub fn vault_name(&self, vault_id: &VaultId) -> Result<Option<String>> {
        let Some(id) = self.settings_item_id(vault_id)? else {
            return Ok(None);
        };
        let v = self.vault(vault_id)?;
        let r = v.records.get(&id).ok_or(Error::UnknownItem)?;
        Ok(Some(open_overview(v, r)?.common.title))
    }

    /// Creates the shared Keyring vault (`keyring = "shared"`, title
    /// [`KEYRING_SHARED_VAULT_TITLE`]).
    pub async fn create_shared_keyring_vault(&mut self) -> Result<VaultId> {
        self.create_vault_with(KEYRING_SHARED_VAULT_TITLE, Some(KeyringBinding::Shared))
            .await
    }

    /// The one-time claim (§19.4): binds the legacy vault `vault_id` to this device and renames it.
    /// Refused ([`Error::Protocol`]) when the vault isn't `Legacy` or this device already has its
    /// own vault. Moves no item.
    pub async fn claim_keyring_vault(&mut self, vault_id: VaultId) -> Result<CommitReport> {
        let layout = self.keyring_layout()?;
        if layout.own.is_some() {
            return Err(Error::Protocol(
                "this device already has its own Keyring vault",
            ));
        }
        if self.keyring_role(&vault_id)? != Some(KeyringRole::Legacy) {
            return Err(Error::Protocol("not an unclaimed Keyring vault"));
        }
        let me = self.device.device_id;
        let title = keyring_vault_title(&self.device.device_name);
        self.edit_keyring_settings(vault_id, Some(KeyringBinding::Device(me)), title)
            .await
    }

    /// Renames this device's own Keyring vault to [`keyring_vault_title`] of `device_name` (the
    /// device's current name as the server lists it), if it differs (§19.7). `Ok(None)`: nothing
    /// to do.
    pub async fn rename_own_keyring_vault(
        &mut self,
        device_name: &str,
    ) -> Result<Option<CommitReport>> {
        let Some(own) = self.keyring_layout()?.own else {
            return Ok(None);
        };
        let title = keyring_vault_title(device_name);
        let item_id = self.settings_item_id(&own)?.ok_or(Error::UnknownItem)?;
        let v = self.vault(&own)?;
        let r = v.records.get(&item_id).ok_or(Error::UnknownItem)?;
        if open_overview(v, r)?.common.title == title {
            return Ok(None);
        }
        Ok(Some(self.edit_keyring_settings(own, None, title).await?))
    }

    /// One edit of a vault's settings item: the title, and `binding` where the item has none.
    async fn edit_keyring_settings(
        &mut self,
        vault_id: VaultId,
        binding: Option<KeyringBinding>,
        title: String,
    ) -> Result<CommitReport> {
        let item_id = self
            .settings_item_id(&vault_id)?
            .ok_or(Error::UnknownItem)?;
        let base = self.edit_base(&vault_id, &item_id)?;
        let (mut ov, det) = base.parts()?;
        let OverviewBody::VaultSettings(s) = &mut ov.body else {
            return Err(Error::Protocol("vault_settings item has another type"));
        };
        if s.keyring.is_none() {
            s.keyring = binding.and_then(KeyringBinding::to_value);
        }
        ov.common.title = title;
        ov.common.updated_at = self.config.now();
        ov.common.updated_by = Some(self.device.device_id);
        let edit = ItemEdit::update(base, &ov, &det)?;
        self.commit(vault_id, vec![edit], vec![]).await
    }
}
