//! Items: reading (overviews eagerly, details on demand, crypto §4.1), writing with optimistic
//! concurrency (api.md §5.3), conflict handling (§5.5, [`super::merge`]), trash and purge (§5.4),
//! batch import (§5.6) and vault creation / checkpoint refresh (`account/commit`, §5.3).

use std::collections::BTreeMap;

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::http::Call;
use super::merge::{MergeOutcome, merge_item};
use super::state::{Record, VaultView};
use super::sync::{open_details, open_overview, open_record};
use super::transport::{Method, Transport};
use super::wire::{
    AccountCommitWire, HeadWire, PutWire, VaultCommitWire, VaultCreateWire, to_body,
};
use crate::device::{OpCode, OpTarget};
use crate::encoding::{AttachmentId, ItemId, VaultId};
use crate::envelope::{ItemContext, Part, generate_item_key, seal_item};
use crate::import::ImportPlan;
use crate::keys::{GrantContext, VaultKey, seal_vault_key_grant};
use crate::manifest::{
    AccountManifestBody, AccountVaultEntry, BundleBlobs, VaultItemEntry, VaultManifest,
    VaultManifestBody, sign_account_manifest, sign_vault_manifest,
};
use crate::model::{
    CommonDetails, CommonOverview, DEFAULT_TRASH_RETENTION_DAYS, Details, DetailsBody, ItemType,
    Ms, Overview, OverviewBody, VaultSettingsDetails, VaultSettingsOverview,
};
use crate::rng::{OsRng, SecureRng};

pub use super::merge::ItemPlain;

/// Most puts per ordinary commit (api.md §5.3).
pub const MAX_PUTS_PER_COMMIT: usize = 200;
/// Retries after a conflict (api.md §5.5: "at most 3 times").
const CONFLICT_RETRIES: usize = 3;

/// One item write: a new item, or an edit of an existing one with the revision it started from (the
/// merge base, kept in RAM only, D3).
pub struct ItemEdit {
    /// Vault.
    pub vault_id: VaultId,
    /// Item (client-generated for a new item; ids are never reused).
    pub item_id: ItemId,
    base: Option<(u64, ItemPlain)>,
    local: ItemPlain,
    /// `attachment_ids` of the put (api.md §5.3 step 7): `None` = unchanged, `Some(list)` = exactly
    /// these after the commit.
    pub attachment_ids: Option<Vec<AttachmentId>>,
}

impl core::fmt::Debug for ItemEdit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ItemEdit")
            .field("vault_id", &self.vault_id)
            .field("item_id", &self.item_id)
            .field("base_revision", &self.base.as_ref().map(|b| b.0))
            .finish_non_exhaustive()
    }
}

impl ItemEdit {
    /// A new item with a fresh id.
    pub fn new_item(vault_id: VaultId, ov: &Overview, det: &Details) -> Result<Self> {
        Ok(Self {
            vault_id,
            item_id: ItemId::random(&mut OsRng)?,
            base: None,
            local: ItemPlain::from_parts(ov, det)?,
            attachment_ids: None,
        })
    }

    /// A new item with a given id (an attachment was uploaded for this id first, api.md §6).
    pub fn new_item_with_id(
        vault_id: VaultId,
        item_id: ItemId,
        ov: &Overview,
        det: &Details,
    ) -> Result<Self> {
        Ok(Self {
            vault_id,
            item_id,
            base: None,
            local: ItemPlain::from_parts(ov, det)?,
            attachment_ids: None,
        })
    }

    /// An edit of `base` (from [`Client::edit_base`], taken when the editor opened).
    pub fn update(base: EditBase, ov: &Overview, det: &Details) -> Result<Self> {
        Ok(Self {
            vault_id: base.vault_id,
            item_id: base.item_id,
            local: ItemPlain::from_parts(ov, det)?,
            base: Some((base.revision, base.plain)),
            attachment_ids: None,
        })
    }

    /// Test only (`test-vectors`): a new item from already encoded parts, e.g. one a newer version
    /// wrote (data-model §1.2 rule 3), which this writer refuses to encode. Never in a shipped build
    /// (CI's `cargo tree` check keeps `test-vectors` out of normal edges).
    #[cfg(any(test, feature = "test-vectors"))]
    #[doc(hidden)]
    pub fn new_item_raw(vault_id: VaultId, plain: ItemPlain) -> Result<Self> {
        Ok(Self {
            vault_id,
            item_id: ItemId::random(&mut OsRng)?,
            base: None,
            local: plain,
            attachment_ids: None,
        })
    }

    /// Sets `attachment_ids` (exactly these after the commit).
    pub fn with_attachments(mut self, ids: Vec<AttachmentId>) -> Self {
        self.attachment_ids = Some(ids);
        self
    }
}

/// The revision an edit starts from: what the three-way merge uses as its base (api.md §5.5).
pub struct EditBase {
    vault_id: VaultId,
    item_id: ItemId,
    revision: u64,
    plain: ItemPlain,
}

impl EditBase {
    /// The decoded parts, to fill the editor.
    pub fn parts(&self) -> Result<(Overview, Details)> {
        Ok(self.plain.decode()?)
    }

    /// The revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }
}

/// What happened to one item in a commit beyond a plain write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitNote {
    /// The edit was merged with a newer remote revision.
    Merged {
        /// The item.
        item_id: ItemId,
    },
    /// Same field changed on both sides: remote kept; the local version is the new item `copy_id`
    /// (`conflict_of` = `item_id`), listed in the "Conflicts" view.
    ConflictCopy {
        /// The item.
        item_id: ItemId,
        /// The copy.
        copy_id: ItemId,
        /// Fields that conflicted (`details.password`, …).
        fields: Vec<String>,
    },
    /// The remote side purged the item; the local edit became the new item `new_id`.
    Recreated {
        /// The purged item.
        old_id: ItemId,
        /// The new item.
        new_id: ItemId,
    },
    /// The remote side trashed the item; the edit is kept and the item stays trashed.
    KeptTrashed {
        /// The item.
        item_id: ItemId,
    },
    /// Both sides saved a rotation candidate: remote won, the local rotation attempt must abort.
    RotationAborted {
        /// The item.
        item_id: ItemId,
    },
}

/// The outcome of a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitReport {
    /// The vault head after the commit.
    pub head_seq: u64,
    /// Items written (id, revision).
    pub written: Vec<(ItemId, u64)>,
    /// Merges and conflicts to tell the user about.
    pub notes: Vec<CommitNote>,
    /// Retries needed (0 = no conflict).
    pub retries: usize,
}

/// A sealed put of a planned commit.
pub(crate) struct Put {
    pub(crate) record: Record,
    pub(crate) attachment_ids: Option<Vec<AttachmentId>>,
}

/// Seals `plain` as `(vault, item, revision)` under the vault key.
pub(crate) fn seal_plain(
    key: &VaultKey,
    key_epoch: u32,
    vault_id: VaultId,
    item_id: ItemId,
    revision: u64,
    plain: &ItemPlain,
) -> Result<Record> {
    let ctx = ItemContext {
        vault_id,
        item_id,
        item_type: plain.item_type.to_u16(),
        revision,
        vault_key_epoch: key_epoch,
    };
    let ik = generate_item_key(&mut OsRng)?;
    let sealed = seal_item(
        key,
        &ctx,
        &ik,
        &plain.overview,
        plain.details.expose_secret(),
        &mut OsRng,
    )?;
    Ok(Record {
        vault_id,
        item_id,
        item_type: ctx.item_type,
        revision,
        vault_key_epoch: key_epoch,
        wrapped_item_key: sealed.wrapped_item_key,
        overview: sealed.overview,
        details: sealed.details,
    })
}

/// The manifest entries of a record set.
pub(crate) fn entries<'a>(recs: impl Iterator<Item = &'a Record>) -> Result<Vec<VaultItemEntry>> {
    recs.map(|r| {
        Ok(VaultItemEntry {
            item_id: r.item_id,
            revision: r.revision,
            record_hash: r.hash()?,
        })
    })
    .collect()
}

/// The decrypted payloads of a record.
fn plain_of(v: &VaultView, r: &Record) -> Result<ItemPlain> {
    Ok(ItemPlain {
        item_type: ItemType::from_u16(r.item_type),
        overview: open_record(v, r, Part::Overview)?.expose_secret().to_vec(),
        details: open_record(v, r, Part::Details)?,
    })
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    // --- reads ------------------------------------------------------------------------------------

    /// Every item's overview in a vault (list, search, matcher).
    pub fn overviews(&self, vault_id: &VaultId) -> Result<Vec<(ItemId, Overview)>> {
        let v = self.vault(vault_id)?;
        v.records
            .values()
            .map(|r| Ok((r.item_id, open_overview(v, r)?)))
            .collect()
    }

    /// One item, both parts (details decrypted on demand).
    pub fn item(&self, vault_id: &VaultId, item_id: &ItemId) -> Result<(Overview, Details)> {
        let v = self.vault(vault_id)?;
        let r = v.records.get(item_id).ok_or(Error::UnknownItem)?;
        Ok((open_overview(v, r)?, open_details(v, r)?))
    }

    /// The base of an edit, taken when the editor opens (api.md §5.5: the revision the edit started
    /// from, held in RAM).
    pub fn edit_base(&self, vault_id: &VaultId, item_id: &ItemId) -> Result<EditBase> {
        let v = self.vault(vault_id)?;
        let r = v.records.get(item_id).ok_or(Error::UnknownItem)?;
        let plain = plain_of(v, r)?;
        let (ov, det) = plain.decode()?;
        if !ov.editable() || det.version.needs_newer_reader() {
            return Err(Error::ReadOnlyItem);
        }
        Ok(EditBase {
            vault_id: *vault_id,
            item_id: *item_id,
            revision: r.revision,
            plain,
        })
    }

    // --- writes -----------------------------------------------------------------------------------

    /// Commits item writes and purges to one vault (api.md §5.3), at most 200 puts. On
    /// `manifest_conflict` / `item_conflict` / `item_deleted` it syncs (verified), rebases each edit
    /// with the three-way merge of §5.5, signs a new manifest on the new head and retries, at most 3
    /// times, then fails with [`Error::ConflictRetriesExhausted`].
    pub async fn commit(
        &mut self,
        vault_id: VaultId,
        edits: Vec<ItemEdit>,
        deletes: Vec<ItemId>,
    ) -> Result<CommitReport> {
        self.commit_with_action(vault_id, edits, deletes, None)
            .await
    }

    /// The items of a vault whose time in the trash is over (`now > trashed_at + retention`,
    /// data-model §3.1; the retention of its `vault_settings`), longest there first. None in a vault
    /// this account may only read.
    pub fn trash_due(&self, vault_id: &VaultId) -> Result<Vec<ItemId>> {
        let Some(days) = self.trash_retention_days(vault_id)? else {
            return Ok(Vec::new());
        };
        let ovs = self.overviews(vault_id)?;
        let now = self.config.now();
        let mut due: Vec<(u64, ItemId)> = ovs
            .iter()
            .filter(|(_, ov)| ov.common.purge_due(now, u64::from(days)))
            .map(|(id, ov)| (ov.common.trashed_at.unwrap_or(0), *id))
            .collect();
        due.sort_unstable();
        Ok(due.into_iter().map(|(_, id)| id).collect())
    }

    /// Purges those of `items` that are due ([`trash_due`](Self::trash_due)), in one commit. Unlike
    /// [`purge`](Self::purge) it looks again after a conflict, so an item that another device took
    /// out of the trash meanwhile stays. Returns the items it deleted.
    pub async fn purge_due(&mut self, vault_id: VaultId, items: &[ItemId]) -> Result<Vec<ItemId>> {
        let mut retries = 0;
        loop {
            let mut due = self.trash_due(&vault_id)?;
            due.retain(|id| items.contains(id));
            if due.is_empty() {
                return Ok(due);
            }
            match self
                .commit_once(vault_id, &mut [], &due, None, retries)
                .await?
            {
                Some(_) => return Ok(due),
                None => retries += 1,
            }
        }
    }

    /// [`commit`](Self::commit) carrying `action_id` and the declared `params_hash` in the body
    /// (the keyless `policy` claim of [`Client::write_account_policy_claimed`]).
    pub(crate) async fn commit_with_action(
        &mut self,
        vault_id: VaultId,
        mut edits: Vec<ItemEdit>,
        deletes: Vec<ItemId>,
        claim: Option<(crate::encoding::ActionId, [u8; 32])>,
    ) -> Result<CommitReport> {
        if edits.iter().any(|e| e.vault_id != vault_id) {
            return Err(Error::UnknownVault);
        }
        let mut retries = 0;
        loop {
            match self
                .commit_once(vault_id, &mut edits, &deletes, claim, retries)
                .await?
            {
                Some(report) => return Ok(report),
                None => retries += 1,
            }
        }
    }

    /// One attempt of a commit, after `retries` earlier ones. `None`: the vault had moved, and this
    /// client has read it again; try once more.
    async fn commit_once(
        &mut self,
        vault_id: VaultId,
        edits: &mut [ItemEdit],
        deletes: &[ItemId],
        claim: Option<(crate::encoding::ActionId, [u8; 32])>,
        retries: usize,
    ) -> Result<Option<CommitReport>> {
        self.ensure_fresh().await?;
        let mut notes = Vec::new();
        let (puts, dels) = self.plan_commit(vault_id, edits, deletes, &mut notes)?;
        if puts.len() > MAX_PUTS_PER_COMMIT {
            return Err(Error::Protocol("more than 200 puts in one commit"));
        }
        let (m, base_seq) = self.next_vault_manifest(vault_id, &puts, &dels)?;
        let body = to_body(&VaultCommitWire {
            action_id: claim.map(|c| c.0),
            params_hash: claim.map(|c| c.1),
            base_seq,
            manifest: m.bytes(),
            puts: puts
                .iter()
                .map(|p| PutWire {
                    record: &p.record,
                    attachment_ids: p.attachment_ids.as_deref(),
                })
                .collect(),
            deletes: &dels,
        })?;
        let res = self
            .call(
                Call::post(format!("/v1/vaults/{vault_id}/commit"))
                    .json_bytes(body)
                    .idem()?,
            )
            .await;
        match res {
            Ok(r) => {
                let h: HeadWire = super::wire::parse(&r.body, "commit")?;
                if h.head_seq != m.body().seq || h.head_hash != *m.hash() {
                    return Err(Error::Protocol("commit head differs from the manifest"));
                }
                let written = puts
                    .iter()
                    .map(|p| (p.record.item_id, p.record.revision))
                    .collect();
                let view = self
                    .account
                    .as_mut()
                    .and_then(|a| a.vaults.get_mut(&vault_id))
                    .ok_or(Error::UnknownVault)?;
                for d in &dels {
                    view.records.remove(d);
                }
                for p in puts {
                    view.records.insert(p.record.item_id, p.record);
                }
                view.head = m;
                Ok(Some(CommitReport {
                    head_seq: h.head_seq,
                    written,
                    notes,
                    retries,
                }))
            }
            Err(e)
                if retries < CONFLICT_RETRIES
                    && (e.is_api("manifest_conflict")
                        || e.is_api("item_conflict")
                        || e.is_api("item_deleted")) =>
            {
                self.sync().await?;
                Ok(None)
            }
            Err(e) if e.is_api("manifest_conflict") || e.is_api("item_conflict") => {
                Err(Error::ConflictRetriesExhausted)
            }
            Err(e) => Err(e),
        }
    }

    /// Seals every edit against the current verified head, merging where the server moved.
    fn plan_commit(
        &self,
        vault_id: VaultId,
        edits: &mut [ItemEdit],
        deletes: &[ItemId],
        notes: &mut Vec<CommitNote>,
    ) -> Result<(Vec<Put>, Vec<ItemId>)> {
        let now = self.config.now();
        let v = self.vault(&vault_id)?;
        let mut puts = Vec::with_capacity(edits.len());
        for e in edits.iter_mut() {
            let current = v.records.get(&e.item_id);
            match (&e.base, current) {
                (None, None) => {
                    puts.push(self.put(v, e.item_id, 1, &e.local, e.attachment_ids.clone())?)
                }
                (Some((rev, _)), Some(cur)) if *rev == cur.revision => {
                    puts.push(self.put(
                        v,
                        e.item_id,
                        cur.revision + 1,
                        &e.local,
                        e.attachment_ids.clone(),
                    )?);
                }
                (_, Some(cur)) => {
                    let remote = plain_of(v, cur)?;
                    let base = e.base.as_ref().map(|b| &b.1);
                    match merge_item(base, &e.local, &remote, e.item_id, now)? {
                        MergeOutcome::Merged { item, notes: n } => {
                            notes.push(CommitNote::Merged { item_id: e.item_id });
                            note_flags(notes, e.item_id, &n);
                            puts.push(self.put(
                                v,
                                e.item_id,
                                cur.revision + 1,
                                &item,
                                e.attachment_ids.clone(),
                            )?);
                        }
                        MergeOutcome::Conflict {
                            item,
                            copy,
                            notes: n,
                        } => {
                            let copy_id = ItemId::random(&mut OsRng)?;
                            notes.push(CommitNote::ConflictCopy {
                                item_id: e.item_id,
                                copy_id,
                                fields: n.conflicting_fields.clone(),
                            });
                            note_flags(notes, e.item_id, &n);
                            if let Some(item) = item {
                                puts.push(self.put(
                                    v,
                                    e.item_id,
                                    cur.revision + 1,
                                    &item,
                                    e.attachment_ids.clone(),
                                )?);
                            }
                            puts.push(self.put(v, copy_id, 1, &copy, None)?);
                        }
                    }
                }
                (Some(_), None) => {
                    // Remote purged it: the local edit becomes a new item (ids are never reused).
                    let new_id = ItemId::random(&mut OsRng)?;
                    notes.push(CommitNote::Recreated {
                        old_id: e.item_id,
                        new_id,
                    });
                    e.item_id = new_id;
                    e.base = None;
                    e.attachment_ids = None;
                    puts.push(self.put(v, new_id, 1, &e.local, None)?);
                }
            }
        }
        let dels: Vec<ItemId> = deletes
            .iter()
            .filter(|d| v.records.contains_key(d))
            .copied()
            .collect();
        Ok((puts, dels))
    }

    pub(crate) fn put(
        &self,
        v: &VaultView,
        item_id: ItemId,
        revision: u64,
        plain: &ItemPlain,
        attachment_ids: Option<Vec<AttachmentId>>,
    ) -> Result<Put> {
        let item_vault = v.head.body().vault_id;
        Ok(Put {
            record: seal_plain(&v.key, v.key_epoch, item_vault, item_id, revision, plain)?,
            attachment_ids,
        })
    }

    /// The next manifest of `vault_id` with `puts` applied and `deletes` removed, signed with the
    /// current epoch's `UserSignKP`; and the base seq.
    pub(crate) fn next_vault_manifest(
        &self,
        vault_id: VaultId,
        puts: &[Put],
        deletes: &[ItemId],
    ) -> Result<(VaultManifest, u64)> {
        let a = self.account()?;
        let v = a.vaults.get(&vault_id).ok_or(Error::UnknownVault)?;
        let mut items: BTreeMap<ItemId, &Record> = v.records.iter().map(|(k, r)| (*k, r)).collect();
        for d in deletes {
            items.remove(d);
        }
        for p in puts {
            items.insert(p.record.item_id, &p.record);
        }
        let mut body =
            VaultManifestBody::successor(&v.head, self.device.device_id, self.config.now());
        body.vault_key_epoch = v.key_epoch;
        body.signer_epoch = a.user_key_epoch;
        body.items = entries(items.values().copied())?;
        Ok((
            sign_vault_manifest(&body, a.bundle.user_sign_kp())?,
            v.head.body().seq,
        ))
    }

    /// Moves an item to the trash (`trashed_at`, data-model §3.1): an ordinary put (§5.4).
    pub async fn trash(&mut self, vault_id: VaultId, item_id: ItemId) -> Result<CommitReport> {
        self.set_trashed(vault_id, item_id, true).await
    }

    /// Takes an item out of the trash.
    pub async fn untrash(&mut self, vault_id: VaultId, item_id: ItemId) -> Result<CommitReport> {
        self.set_trashed(vault_id, item_id, false).await
    }

    /// Takes an item out of the archive ([`rotation::unarchive`](crate::rotation::unarchive), which
    /// refuses a closed account). `None` when it wasn't archived.
    pub async fn unarchive(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
    ) -> Result<Option<CommitReport>> {
        let base = self.edit_base(&vault_id, &item_id)?;
        let (mut ov, det) = base.parts()?;
        if !crate::rotation::unarchive(&mut ov)? {
            return Ok(None);
        }
        ov.common.updated_at = self.config.now();
        ov.common.updated_by = Some(self.device.device_id);
        let edit = ItemEdit::update(base, &ov, &det)?;
        self.commit(vault_id, vec![edit], vec![]).await.map(Some)
    }

    /// Days after which this vault's trash is emptied (`trash_retention_days` of its
    /// `vault_settings`, the default without one; data-model §2.9, §3.1). `None` in a vault this
    /// account may only read: this device purges nothing there.
    pub fn trash_retention_days(&self, vault_id: &VaultId) -> Result<Option<u32>> {
        let v = self.vault(vault_id)?;
        if !matches!(v.role.as_str(), "owner" | "write") {
            return Ok(None);
        }
        let settings = match self.settings_item_id(vault_id)? {
            Some(id) => v.records.get(&id),
            None => None,
        };
        let days = match settings.map(|r| open_overview(v, r)).transpose()? {
            Some(Overview {
                body: OverviewBody::VaultSettings(s),
                ..
            }) => s.effective_retention_days(),
            _ => DEFAULT_TRASH_RETENTION_DAYS,
        };
        Ok(u32::try_from(days).ok())
    }

    async fn set_trashed(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        on: bool,
    ) -> Result<CommitReport> {
        let base = self.edit_base(&vault_id, &item_id)?;
        let (mut ov, det) = base.parts()?;
        let now = self.config.now();
        ov.common.trashed_at = on.then_some(now);
        ov.common.updated_at = now;
        ov.common.updated_by = Some(self.device.device_id);
        let edit = ItemEdit::update(base, &ov, &det)?;
        self.commit(vault_id, vec![edit], vec![]).await
    }

    /// Purges items (deletes in a commit; the item is absent from the next manifest, §5.4).
    pub async fn purge(&mut self, vault_id: VaultId, items: Vec<ItemId>) -> Result<CommitReport> {
        self.commit(vault_id, vec![], items).await
    }

    /// Commits an import plan (rotation-agent §1.5, api.md §5.6) to `vault_id`: new logins, and the
    /// changes the plan makes to existing ones, in chunks of ≤ 200 puts, each its own atomic commit
    /// with its own `Idempotency-Key`. Resumable: rebuild the plan from the vault and commit again;
    /// rows that landed are duplicates then and change nothing. Returns one report per chunk.
    pub async fn commit_import(
        &mut self,
        vault_id: VaultId,
        plan: &ImportPlan,
    ) -> Result<Vec<CommitReport>> {
        let now = self.config.now();
        let mut edits = Vec::new();
        for entry in &plan.entries {
            if let Some(p) = entry.new_item() {
                let (ov, det) = p.to_new_item(now, &mut OsRng)?;
                edits.push(ItemEdit::new_item(vault_id, &ov, &det)?);
            }
            if let Some(id) = entry.vault_item() {
                let base = self.edit_base(&vault_id, &id)?;
                let (mut ov, mut det) = base.parts()?;
                if entry.apply_to_existing(&mut ov, &mut det, now, &mut OsRng)? {
                    edits.push(ItemEdit::update(base, &ov, &det)?);
                }
            }
        }
        let mut reports = Vec::new();
        while !edits.is_empty() {
            let rest = edits.split_off(edits.len().min(MAX_PUTS_PER_COMMIT));
            let chunk = core::mem::replace(&mut edits, rest);
            reports.push(self.commit(vault_id, chunk, vec![]).await?);
        }
        Ok(reports)
    }

    // --- account-level writes (`account/commit`, device-op 0x08) -----------------------------------

    /// The next kind 0x00 account manifest body on the verified head, with every vault checkpoint
    /// refreshed to the newest head this device verified (crypto §5.1 "should refresh").
    pub(crate) fn next_account_body(&self) -> Result<AccountManifestBody> {
        let a = self.account()?;
        let mut body =
            AccountManifestBody::successor(&a.head, self.device.device_id, self.config.now());
        for e in &mut body.vaults {
            if let Some(v) = a.vaults.get(&e.vault_id) {
                e.checkpoint = Some(v.head.point());
            }
        }
        Ok(body)
    }

    /// Posts an `account/commit` (api.md §5.3) and syncs.
    async fn account_commit(
        &mut self,
        body: &AccountManifestBody,
        creates: Vec<VaultCreateWire<'_>>,
        deletes: &[VaultId],
    ) -> Result<HeadWire> {
        let a = self.account()?;
        let m = sign_account_manifest(
            body,
            a.bundle.user_sign_kp(),
            &BundleBlobs {
                bundle_kek: &a.bundle_kek,
                bundle_recovery: &a.bundle_recovery,
            },
        )?;
        let bytes = to_body(&AccountCommitWire {
            base_seq: a.head.body().seq,
            account_manifest: m.bytes(),
            vault_creates: creates,
            vault_deletes: deletes,
            auth_key: None,
        })?;
        let r = self
            .op_call(
                Method::Post,
                "/v1/account/commit",
                bytes,
                OpCode::AccountCommit,
                OpTarget::None,
            )
            .await?;
        let h: HeadWire = super::wire::parse(&r.body, "account commit")?;
        self.sync().await?;
        Ok(h)
    }

    /// A kind 0x00 `account/commit` that refreshes every vault's checkpoint to this device's
    /// verified head (crypto §5.1, api.md §5.2 "writers should refresh checkpoints").
    pub async fn refresh_checkpoints(&mut self) -> Result<HeadWire> {
        self.ensure_fresh().await?;
        let body = self.next_account_body()?;
        self.account_commit(&body, vec![], &[]).await
    }

    /// Creates a vault (api.md §5.3 `vault_creates`): a new `VaultKey`, its grant to this account,
    /// the `vault_settings` item named `name`, the vault's first manifest and the account manifest
    /// listing it. Returns the new vault's id.
    pub async fn create_vault(&mut self, name: &str) -> Result<VaultId> {
        self.create_vault_with(name, None).await
    }

    /// [`create_vault`](Self::create_vault) with a D73 `keyring` binding in its settings item
    /// (data-model §19.1): set at creation, never changed afterwards.
    pub(crate) async fn create_vault_with(
        &mut self,
        name: &str,
        keyring: Option<crate::model::KeyringBinding>,
    ) -> Result<VaultId> {
        self.ensure_fresh().await?;
        let now = self.config.now();
        let a = self.account()?;
        let vault_id = VaultId::random(&mut OsRng)?;
        let vk = VaultKey::random(&mut OsRng)?;
        let pks = a.bundle.public_keys();
        let grant = seal_vault_key_grant(
            &vk,
            &pks.kem,
            &GrantContext {
                vault_id,
                recipient_account_id: self.device.account_id,
                vault_key_epoch: 1,
            },
            &mut OsRng,
        )?;
        let settings = match keyring.and_then(crate::model::KeyringBinding::to_value) {
            None => settings_item(name, now)?,
            Some(k) => {
                let ov = Overview::new(
                    CommonOverview::new(name, now),
                    OverviewBody::VaultSettings(VaultSettingsOverview {
                        keyring: Some(k),
                        ..VaultSettingsOverview::default()
                    }),
                );
                let det = Details::new(
                    CommonDetails::default(),
                    DetailsBody::VaultSettings(VaultSettingsDetails::default()),
                );
                ItemPlain::from_parts(&ov, &det)?
            }
        };
        let rec = seal_plain(&vk, 1, vault_id, ItemId::random(&mut OsRng)?, 1, &settings)?;
        let vm = sign_vault_manifest(
            &VaultManifestBody {
                vault_id,
                seq: 1,
                prev_hash: [0; 32],
                vault_key_epoch: 1,
                signer_epoch: a.user_key_epoch,
                writer_device_id: self.device.device_id,
                created_at_ms: now,
                items: entries(core::iter::once(&rec))?,
            },
            a.bundle.user_sign_kp(),
        )?;
        let mut body = self.next_account_body()?;
        body.vaults.push(AccountVaultEntry {
            vault_id,
            vault_key_epoch: 1,
            grant_hash: grant.hash(),
            checkpoint: None,
        });
        body.vaults.sort_by_key(|v| v.vault_id);
        let creates = vec![VaultCreateWire {
            vault_id,
            grant: grant.as_bytes(),
            vault_manifest: vm.bytes(),
            puts: vec![PutWire {
                record: &rec,
                attachment_ids: None,
            }],
        }];
        self.account_commit(&body, creates, &[]).await?;
        Ok(vault_id)
    }
}

fn note_flags(notes: &mut Vec<CommitNote>, item_id: ItemId, n: &super::merge::MergeNotes) {
    if n.kept_trashed {
        notes.push(CommitNote::KeptTrashed { item_id });
    }
    if n.rotation_aborted {
        notes.push(CommitNote::RotationAborted { item_id });
    }
}

/// The `vault_settings` item of a new vault (data-model §2.9).
pub(crate) fn settings_item(name: &str, now: Ms) -> Result<ItemPlain> {
    settings_item_with(name, now, VaultSettingsDetails::default())
}

/// The `vault_settings` item of the personal vault, created at sign-up: like [`settings_item`], plus a
/// random 32-byte `hibp_decoy_key` (api.md §7.1 CR-9: "created with the vault"; personal vault only,
/// data-model §2.9).
pub(crate) fn personal_settings_item(name: &str, now: Ms) -> Result<ItemPlain> {
    settings_item_with(
        name,
        now,
        VaultSettingsDetails {
            hibp_decoy_key: Some(OsRng.secret_array::<32>()?),
        },
    )
}

/// [`personal_settings_item`] carrying a signed `account_policy` (keyless sign-up, crypto §26.8).
pub(crate) fn personal_settings_item_with_policy(
    name: &str,
    now: Ms,
    policy: &crate::policy::AccountPolicy,
) -> Result<ItemPlain> {
    let ov = Overview::new(
        CommonOverview::new(name, now),
        OverviewBody::VaultSettings(VaultSettingsOverview {
            account_policy: Some(policy.to_value()),
            ..VaultSettingsOverview::default()
        }),
    );
    let det = Details::new(
        CommonDetails::default(),
        DetailsBody::VaultSettings(VaultSettingsDetails {
            hibp_decoy_key: Some(OsRng.secret_array::<32>()?),
        }),
    );
    Ok(ItemPlain::from_parts(&ov, &det)?)
}

fn settings_item_with(name: &str, now: Ms, details: VaultSettingsDetails) -> Result<ItemPlain> {
    let ov = Overview::new(
        CommonOverview::new(name, now),
        OverviewBody::VaultSettings(VaultSettingsOverview::default()),
    );
    let det = Details::new(
        CommonDetails::default(),
        DetailsBody::VaultSettings(details),
    );
    Ok(ItemPlain::from_parts(&ov, &det)?)
}

#[cfg(test)]
mod settings_tests {
    use super::*;
    use crate::model::decode_details;

    fn key_of(p: &ItemPlain) -> Option<[u8; 32]> {
        let d = decode_details(p.item_type, p.details.expose_secret()).unwrap();
        match d.body {
            DetailsBody::VaultSettings(s) => s.hibp_decoy_key.map(|k| *k.expose_secret()),
            _ => panic!("not vault_settings"),
        }
    }

    #[test]
    fn personal_vault_gets_a_decoy_key() {
        assert_eq!(key_of(&settings_item("Other", 1).unwrap()), None);
        let a = key_of(&personal_settings_item("Personal", 1).unwrap()).unwrap();
        let b = key_of(&personal_settings_item("Personal", 1).unwrap()).unwrap();
        assert_ne!(a, b);
    }
}
