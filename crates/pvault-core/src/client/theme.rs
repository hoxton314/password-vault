//! Reading and setting the account's UI theme (data-model §2.9 `vault_settings.theme`).

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::items::{CommitReport, ItemEdit};
use super::sync::open_overview;
use super::transport::Transport;
use crate::model::OverviewBody;
use crate::theme::Theme;

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// The raw `theme` value of the personal vault's `vault_settings` (verbatim, possibly unknown).
    /// `Ok(None)` when it isn't set, when there is no settings item, or when the personal vault can't
    /// be chosen; a client shows [`Theme::parse`] of it.
    pub fn theme_value(&self) -> Result<Option<String>> {
        Ok(self.settings_theme()?.flatten())
    }

    /// The account's theme: [`Theme::parse`] of [`theme_value`](Self::theme_value).
    pub fn theme(&self) -> Result<Theme> {
        Ok(Theme::parse(self.theme_value()?.as_deref()))
    }

    /// The account's theme, if this client knows it yet: `Ok(None)` while there is no personal
    /// vault or no `vault_settings` item in it (before the first sync, data-model §2.9), so a
    /// client keeps its cached theme instead of drawing the default for a moment. A settings item
    /// without a theme, or with an unknown one, is known: [`Theme::Graphite`].
    pub fn theme_known(&self) -> Result<Option<Theme>> {
        Ok(self.settings_theme()?.map(|v| Theme::parse(v.as_deref())))
    }

    /// `None`: no personal vault or settings item (yet); `Some(value)`: the item's raw `theme`.
    fn settings_theme(&self) -> Result<Option<Option<String>>> {
        let Ok(vault_id) = self.personal_vault_id() else {
            return Ok(None);
        };
        let Some(item_id) = self.settings_item_id(&vault_id)? else {
            return Ok(None);
        };
        let v = self.vault(&vault_id)?;
        let r = v.records.get(&item_id).ok_or(Error::UnknownItem)?;
        match open_overview(v, r)?.body {
            OverviewBody::VaultSettings(s) => Ok(Some(s.theme_text().map(str::to_owned))),
            _ => Ok(None),
        }
    }

    /// Sets the account's theme in the personal vault's `vault_settings` and commits it (online, D3).
    /// `Ok(None)` when the stored value already is `theme` (no commit). An unknown stored value is
    /// replaced. Other devices pick it up on their next sync; a concurrent change elsewhere merges by
    /// api.md §5.5 (the first written wins).
    pub async fn set_theme(&mut self, theme: Theme) -> Result<Option<CommitReport>> {
        // `no_owned_vault` / `vault_choice_required` keep their codes (the daemon logs them).
        let vault_id = self.personal_vault_id().map_err(Error::from)?;
        let item_id = self
            .settings_item_id(&vault_id)?
            .ok_or(Error::UnknownItem)?;
        let base = self.edit_base(&vault_id, &item_id)?;
        let (mut ov, det) = base.parts()?;
        let OverviewBody::VaultSettings(s) = &mut ov.body else {
            return Err(Error::Protocol("vault_settings item has another type"));
        };
        if s.theme_text() == Some(theme.as_str()) {
            return Ok(None);
        }
        s.theme = Some(ciborium::Value::Text(theme.as_str().to_owned()));
        ov.common.updated_at = self.config.now();
        ov.common.updated_by = Some(self.device.device_id);
        let edit = ItemEdit::update(base, &ov, &det)?;
        Ok(Some(self.commit(vault_id, vec![edit], vec![]).await?))
    }
}
