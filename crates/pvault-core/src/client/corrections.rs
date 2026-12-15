//! "Teach this field" writes (form-fill.md §10.5, D68 F2) for the standalone extension (WASM). The
//! rules are [`crate::formfill::teach`]'s; the Linux daemon applies the same ones through its request
//! layer. The rate limit ([`CorrectionRateLimiter`](crate::formfill::teach::CorrectionRateLimiter))
//! belongs to the caller: take [`add_field_correction_prepare`](Client::add_field_correction_prepare),
//! acquire the limiter, then [`commit_field_correction`](Client::commit_field_correction).

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::items::{CommitReport, ItemEdit};
use super::sync::open_overview;
use super::transport::Transport;
use crate::encoding::{ItemId, VaultId};
use crate::formfill::FieldAnchor;
use crate::formfill::teach::{self, CorrectionError};
use crate::matcher::Matcher;
use crate::matcher::view::{self, Row};
use crate::model::{CorrectionId, Ms, OverviewBody};
use crate::rng::OsRng;

/// A prepared correction write: nothing is sent until [`Client::commit_field_correction`].
pub struct CorrectionWrite {
    vault_id: VaultId,
    edit: ItemEdit,
}

impl core::fmt::Debug for CorrectionWrite {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CorrectionWrite").finish_non_exhaustive()
    }
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    fn correction_writable(&self, vault_id: &VaultId) -> Result<()> {
        let v = self.vault(vault_id)?;
        if matches!(v.role.as_str(), "owner" | "write") {
            Ok(())
        } else {
            Err(CorrectionError::ReadOnlyItem.into())
        }
    }

    /// Every rule of [`crate::formfill::teach`] for teaching `field` (the page's anchor, from
    /// [`anchor_for`](crate::formfill::anchor_for)) as `kind` on the frame `url` (`top_url`: the tab's
    /// top page when `url` is a frame), and the item edit, without committing. Refusals:
    /// [`Error::Locked`], [`Error::UnknownItem`] / [`Error::UnknownVault`], and the
    /// [`CorrectionError`] codes.
    #[allow(clippy::too_many_arguments)]
    pub fn add_field_correction_prepare(
        &self,
        matcher: &Matcher,
        vault_id: VaultId,
        item_id: ItemId,
        url: &str,
        top_url: Option<&str>,
        field: FieldAnchor,
        kind: &str,
        now: Ms,
    ) -> Result<CorrectionWrite> {
        let host = teach::teach_host(url)?;
        self.account()?;
        let v = self.vault(&vault_id)?;
        let r = v.records.get(&item_id).ok_or(Error::UnknownItem)?;
        teach::check_item(&open_overview(v, r)?)?;
        self.correction_writable(&vault_id)?;
        let mut rows = Vec::new();
        for vid in self.vault_ids() {
            for (iid, overview) in self.overviews(&vid)? {
                rows.push(Row {
                    vault_id: vid,
                    item_id: iid,
                    overview,
                });
            }
        }
        let m = view::match_web(matcher, &rows, url, top_url);
        teach::check_match(&m, &vault_id, &item_id)?;
        let base = self.edit_base(&vault_id, &item_id)?;
        let (mut ov, det) = base.parts()?;
        let OverviewBody::Login(lo) = &mut ov.body else {
            return Err(CorrectionError::ReadOnlyItem.into());
        };
        let id = CorrectionId::random(&mut OsRng)?;
        lo.field_corrections = teach::taught(lo, &host, field, kind, id, now)?;
        ov.common.updated_at = now;
        ov.common.updated_by = Some(self.device.device_id);
        Ok(CorrectionWrite {
            vault_id,
            edit: ItemEdit::update(base, &ov, &det)?,
        })
    }

    /// Commits a [`CorrectionWrite`] (merges like any edit; `field_corrections` merge per element by
    /// `id`, api.md §5.5).
    pub async fn commit_field_correction(&mut self, w: CorrectionWrite) -> Result<CommitReport> {
        self.commit(w.vault_id, vec![w.edit], vec![]).await
    }

    /// Removes one correction (the item views' Remove; allowed on a valid or a malformed element's
    /// absence alike). An ordinary edit: a writable vault and an item this reader may edit; allowed in
    /// the trash and the archive. `Ok(None)` when there is no such correction.
    pub async fn remove_field_correction(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        correction_id: CorrectionId,
    ) -> Result<Option<CommitReport>> {
        self.correction_writable(&vault_id)?;
        let base = self.edit_base(&vault_id, &item_id)?;
        let (mut ov, det) = base.parts()?;
        if !ov.editable() {
            return Err(Error::ReadOnlyItem);
        }
        let OverviewBody::Login(lo) = &mut ov.body else {
            return Ok(None);
        };
        let Some(list) = teach::removed(lo, &correction_id) else {
            return Ok(None);
        };
        lo.field_corrections = list;
        ov.common.updated_at = self.config.now();
        ov.common.updated_by = Some(self.device.device_id);
        let edit = ItemEdit::update(base, &ov, &det)?;
        Ok(Some(self.commit(vault_id, vec![edit], vec![]).await?))
    }
}
