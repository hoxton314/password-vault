//! Writing and removing a login's icon (data-model §2.4 `icon`, §17; rules in [`crate::icon`]).
//!
//! [`Client::set_item_icon`] is the extension's fill/save path (through WASM, or through the Linux
//! daemon in paired mode): it enforces the host rule, the item rules and the 30-day refresh rule,
//! normalises the untrusted PNG, and commits only when something changes. The per-caller rate limit
//! ([`crate::icon::IconRateLimiter`]) belongs to the caller: take
//! [`set_item_icon_prepare`](Client::set_item_icon_prepare), acquire the limiter for
//! [`IconWrite::item_id`], then [`commit_item_icon`](Client::commit_item_icon), so attempts that
//! write nothing don't use the budget. [`Client::remove_item_icon`] is the native editor's "Remove
//! icon". An icon write leaves `updated_at` / `updated_by` alone (it is a background, cosmetic change);
//! a removal is an ordinary user edit and sets them.

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::items::{CommitReport, ItemEdit};
use super::sync::open_overview;
use super::transport::Transport;
use crate::encoding::{ItemId, VaultId};
use crate::icon::{self, IconError};
use crate::model::{ItemIcon, Ms, OverviewBody, StoredIcon};

/// A prepared icon write ([`Client::set_item_icon_prepare`]): nothing is sent until
/// [`Client::commit_item_icon`].
pub struct IconWrite {
    vault_id: VaultId,
    item_id: ItemId,
    edit: ItemEdit,
}

impl IconWrite {
    /// The item (the rate limiter's key).
    pub fn item_id(&self) -> ItemId {
        self.item_id
    }

    /// The item's vault.
    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }
}

impl core::fmt::Debug for IconWrite {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IconWrite").finish_non_exhaustive()
    }
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// The vault holding `item_id`. An id found in two vaults is refused like an unknown one (fail
    /// closed, as the matcher's views do).
    fn icon_vault(&self, item_id: &ItemId) -> Result<VaultId> {
        self.account()?;
        let mut found = None;
        for v in self.vault_ids() {
            if self.vault(&v)?.records.contains_key(item_id) {
                if found.is_some() {
                    return Err(Error::UnknownItem);
                }
                found = Some(v);
            }
        }
        found.ok_or(Error::UnknownItem)
    }

    fn icon_writable(&self, vault_id: &VaultId) -> bool {
        self.vault(vault_id)
            .is_ok_and(|v| matches!(v.role.as_str(), "owner" | "write"))
    }

    /// [`crate::icon::icon_wanted`] for an item of the unlocked account, plus a writable vault:
    /// `true` only when [`set_item_icon`](Self::set_item_icon) could write. Call it before reading
    /// the page's favicon. `false` for anything unknown, locked or refused. Decrypts the overview
    /// only.
    pub fn item_icon_wanted(&self, item_id: &ItemId, page_url: &str, now: Ms) -> bool {
        let Ok(vault_id) = self.icon_vault(item_id) else {
            return false;
        };
        if !self.icon_writable(&vault_id) {
            return false;
        }
        let Ok(v) = self.vault(&vault_id) else {
            return false;
        };
        let Some(r) = v.records.get(item_id) else {
            return false;
        };
        open_overview(v, r).is_ok_and(|ov| icon::icon_wanted(&ov, page_url, now))
    }

    /// The login's icon as pixels ([`decode_stored`](crate::icon::decode_stored)), decrypting only
    /// the overview. `Ok(None)` when the item isn't a login, has no icon, or its stored bytes fail
    /// the check (show no icon). For a list or the item view header, never a security surface.
    pub fn item_icon_pixels(
        &self,
        vault_id: &VaultId,
        item_id: &ItemId,
    ) -> Result<Option<icon::IconPixels>> {
        let v = self.vault(vault_id)?;
        let r = v.records.get(item_id).ok_or(Error::UnknownItem)?;
        let ov = open_overview(v, r)?;
        let OverviewBody::Login(lo) = &ov.body else {
            return Ok(None);
        };
        Ok(lo
            .valid_icon()
            .and_then(|i| icon::decode_stored(&i.png).ok()))
    }

    /// Every check of [`set_item_icon`](Self::set_item_icon) and the item edit, without committing.
    /// `Ok(None)` = nothing to write (the stored icon is younger than 30 days, or the normalised
    /// bytes equal it). Refusals: [`Error::UnknownItem`], [`Error::Locked`], [`Error::ReadOnlyItem`]
    /// (needs a newer reader), and [`IconError`] (`not_writable`, `not_a_login`, `trashed`,
    /// `archived`, `not_https`, `host_mismatch`, and the PNG format codes).
    pub fn set_item_icon_prepare(
        &self,
        item_id: ItemId,
        page_url: &str,
        raw_png: &[u8],
        now: Ms,
    ) -> Result<Option<IconWrite>> {
        let vault_id = self.icon_vault(&item_id)?;
        if !self.icon_writable(&vault_id) {
            return Err(IconError::NotWritable.into());
        }
        let v = self.vault(&vault_id)?;
        let r = v.records.get(&item_id).ok_or(Error::UnknownItem)?;
        let ov = open_overview(v, r)?;
        if !ov.editable() {
            return Err(Error::ReadOnlyItem);
        }
        let lo = icon::item_takes_icon(&ov)?;
        let host = icon::page_host(lo, page_url)?;
        if !icon::icon_stale(lo, now) {
            return Ok(None);
        }
        let png = icon::normalize_png(raw_png)?;
        if lo.valid_icon().is_some_and(|i| i.png == png) {
            return Ok(None);
        }
        let base = self.edit_base(&vault_id, &item_id)?;
        let (mut ov, det) = base.parts()?;
        let OverviewBody::Login(lo) = &mut ov.body else {
            return Err(IconError::NotALogin.into());
        };
        lo.icon = Some(StoredIcon::Valid(ItemIcon {
            png,
            host: host.to_string(),
            captured_at: now,
            extra: Default::default(),
        }));
        Ok(Some(IconWrite {
            vault_id,
            item_id,
            edit: ItemEdit::update(base, &ov, &det)?,
        }))
    }

    /// Commits a [`IconWrite`]. The vault may have moved since the prepare; the commit merges like
    /// any edit (api.md §5.5: `icon` is one field, the remote wins, never a conflict copy).
    pub async fn commit_item_icon(&mut self, w: IconWrite) -> Result<CommitReport> {
        self.commit(w.vault_id, vec![w.edit], vec![]).await
    }

    /// Sets a login's icon from a page's favicon (module docs): `page_url` is the tab's top-level
    /// page, `raw_png` the untrusted favicon bytes, `now` the capture time. `Ok(None)` when nothing
    /// changed. No rate limit here: callers that take page input hold an
    /// [`IconRateLimiter`](crate::icon::IconRateLimiter) and use the prepare / commit pair.
    pub async fn set_item_icon(
        &mut self,
        item_id: ItemId,
        page_url: &str,
        raw_png: &[u8],
        now: Ms,
    ) -> Result<Option<CommitReport>> {
        match self.set_item_icon_prepare(item_id, page_url, raw_png, now)? {
            Some(w) => Ok(Some(self.commit_item_icon(w).await?)),
            None => Ok(None),
        }
    }

    /// Removes a login's icon (the native editor's "Remove icon"; a valid or an invalid one). An
    /// ordinary edit: needs a writable vault and an item this reader may edit; allowed in the trash
    /// and the archive. `Ok(None)` when the item has no icon.
    pub async fn remove_item_icon(&mut self, item_id: ItemId) -> Result<Option<CommitReport>> {
        let vault_id = self.icon_vault(&item_id)?;
        if !self.icon_writable(&vault_id) {
            return Err(IconError::NotWritable.into());
        }
        let base = self.edit_base(&vault_id, &item_id)?;
        let (mut ov, det) = base.parts()?;
        let OverviewBody::Login(lo) = &mut ov.body else {
            return Err(IconError::NotALogin.into());
        };
        if lo.icon.take().is_none() {
            return Ok(None);
        }
        ov.common.updated_at = self.config.now();
        ov.common.updated_by = Some(self.device.device_id);
        let edit = ItemEdit::update(base, &ov, &det)?;
        Ok(Some(self.commit(vault_id, vec![edit], vec![]).await?))
    }
}
