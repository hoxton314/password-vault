//! "Never here" (D115, form-fill.md §13.2, data-model.md §22.1): the hosts on which no client offers
//! to save a **new** login, kept in the personal vault's `vault_settings.never_save`.
//!
//! The list only stops an offer. An update of a saved login, an identity, a card and a login added by
//! hand are never affected.

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::items::{CommitReport, ItemEdit};
use super::sync::open_overview;
use super::transport::Transport;
use crate::formfill::teach::never_save_host;
use crate::model::OverviewBody;

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// The account's "never offer to save here" hosts. Empty while there is no personal vault or
    /// settings item yet.
    pub fn never_save_hosts(&self) -> Result<Vec<String>> {
        let Ok(vault_id) = self.personal_vault_id() else {
            return Ok(Vec::new());
        };
        let Some(item_id) = self.settings_item_id(&vault_id)? else {
            return Ok(Vec::new());
        };
        let v = self.vault(&vault_id)?;
        let r = v.records.get(&item_id).ok_or(Error::UnknownItem)?;
        Ok(match open_overview(v, r)?.body {
            OverviewBody::VaultSettings(s) => s
                .never_save_hosts()
                .into_iter()
                .map(str::to_owned)
                .collect(),
            _ => Vec::new(),
        })
    }

    /// Whether a new login on `url`'s page must not be offered for saving (exact host). A URL that
    /// isn't a web page, or settings that can't be read, answer `false`: the offer shows.
    pub fn is_never_save(&self, url: &str) -> bool {
        never_save_host(url).is_some_and(|h| {
            self.never_save_hosts()
                .is_ok_and(|hosts| hosts.contains(&h))
        })
    }

    /// Adds `url`'s host to the list, or takes it off, and commits it (online, D3). `Ok(None)` when
    /// the list already says so (no commit).
    ///
    /// # Errors
    /// `bad_url` for anything but a web page, `too_many` past
    /// [`MAX_NEVER_SAVE`](crate::model::MAX_NEVER_SAVE) hosts, and the commit's errors.
    pub async fn set_never_save(&mut self, url: &str, on: bool) -> Result<Option<CommitReport>> {
        let host = never_save_host(url).ok_or(Error::NeverSave("bad_url"))?;
        let vault_id = self.personal_vault_id().map_err(Error::from)?;
        let item_id = self
            .settings_item_id(&vault_id)?
            .ok_or(Error::UnknownItem)?;
        let base = self.edit_base(&vault_id, &item_id)?;
        let (mut ov, det) = base.parts()?;
        let OverviewBody::VaultSettings(s) = &mut ov.body else {
            return Err(Error::Protocol("vault_settings item has another type"));
        };
        if !s
            .set_never_save(&host, on)
            .map_err(|()| Error::NeverSave("too_many"))?
        {
            return Ok(None);
        }
        ov.common.updated_at = self.config.now();
        ov.common.updated_by = Some(self.device.device_id);
        let edit = ItemEdit::update(base, &ov, &det)?;
        Ok(Some(self.commit(vault_id, vec![edit], vec![]).await?))
    }
}
