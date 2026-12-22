//! Items on a [`VaultClient`]: lists and details without secrets, one reveal at a time, writes with
//! the §5.5 merge in core, trash, history, attachments, vaults, fill candidates and the CSV import.
//! Item and field shapes follow the Linux desktop (`items::model`).

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use pvault_core::client::{CommitNote, CommitReport, ItemEdit};
use pvault_core::encoding::{AttachmentId, ItemId, VaultId};
use pvault_core::import::{
    ConflictResolution, FlagKind, ImportFormat, NotImportedReason, PlanEntry, TextEncoding,
    VaultLogin, build_plan, parse_csv,
};
use pvault_core::matcher::view::icon_key;
use pvault_core::matcher::{ItemUrls, Matcher, MatcherConfig};
use pvault_core::model::{DetailsBody, Overview, OverviewBody, UrlEntry};
use pvault_core::rng::OsRng;
use pvault_core::secret::SecretBytes;
use pvault_native::ipc::{self, kinds};

use crate::client::{CoreClient, Inner, VaultClient, now_ms};
use crate::error::{PvaultError, Result};
use crate::items::model;
use crate::sensitive::SensitivePurpose;
use crate::tools::{MatchContext, MatchOutcome, OtpCode, outcome};
use crate::types::{
    ItemDetail, ItemDraft, ItemFilter, ItemSummary, PasswordHistoryEntry, UrlRule, VaultInfo,
    parse_id,
};

/// Largest CSV export accepted (as on Linux).
const MAX_IMPORT_BYTES: usize = 16 * 1024 * 1024;

fn item_id(s: &str) -> Result<ItemId> {
    parse_id(s, "item_id", ItemId::from_b64url)
}

pub(crate) fn vault_id(s: &str) -> Result<VaultId> {
    parse_id(s, "vault_id", VaultId::from_b64url)
}

fn not_found(what: &str) -> PvaultError {
    PvaultError::invalid("not_found", format!("no such {what}"))
}

/// `Locked` unless a sync has opened the vaults (an empty list must never stand for "locked").
pub(crate) fn unlocked(c: &CoreClient) -> Result<()> {
    if c.is_unlocked() {
        Ok(())
    } else {
        Err(PvaultError::locked("locked", "the vault is locked"))
    }
}

/// The vault holding `item`.
pub(crate) fn locate(c: &CoreClient, item: &ItemId) -> Result<VaultId> {
    unlocked(c)?;
    c.vault_ids()
        .into_iter()
        .find(|v| c.vault(v).is_ok_and(|vv| vv.records.contains_key(item)))
        .ok_or_else(|| not_found("item"))
}

fn revision(c: &CoreClient, v: &VaultId, id: &ItemId) -> u64 {
    c.vault(v)
        .ok()
        .and_then(|vv| vv.records.get(id).map(|r| r.revision))
        .unwrap_or(0)
}

/// What a commit did beyond a plain write (api.md §5.5).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CommitNoteInfo {
    /// `merged`, `conflict_copy` (the local version became `other_item_id`), `recreated` (the
    /// remote side purged the item; the edit is the new `other_item_id`), `kept_trashed`,
    /// `rotation_aborted`.
    pub kind: String,
    /// The item.
    pub item_id: String,
    /// The copy / new item.
    pub other_item_id: Option<String>,
    /// Conflicting fields (`details.password`, …).
    pub fields: Vec<String>,
}

fn note(n: &CommitNote) -> CommitNoteInfo {
    let (kind, item, other, fields) = match n {
        CommitNote::Merged { item_id } => ("merged", item_id, None, vec![]),
        CommitNote::ConflictCopy {
            item_id,
            copy_id,
            fields,
        } => ("conflict_copy", item_id, Some(copy_id), fields.clone()),
        CommitNote::Recreated { old_id, new_id } => ("recreated", old_id, Some(new_id), vec![]),
        CommitNote::KeptTrashed { item_id } => ("kept_trashed", item_id, None, vec![]),
        CommitNote::RotationAborted { item_id } => ("rotation_aborted", item_id, None, vec![]),
    };
    CommitNoteInfo {
        kind: kind.to_owned(),
        item_id: item.to_b64url(),
        other_item_id: other.map(ItemId::to_b64url),
        fields,
    }
}

/// A saved item.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ItemSaved {
    /// Item id.
    pub item_id: String,
    /// Its new revision.
    pub revision: u64,
    /// Merges and conflict copies to tell the user about.
    pub notes: Vec<CommitNoteInfo>,
}

/// Commits `edits` to `vault`, then reports `id`'s revision.
async fn commit(
    g: &mut Inner,
    vault: VaultId,
    id: ItemId,
    edits: Vec<ItemEdit>,
    deletes: Vec<ItemId>,
) -> Result<ItemSaved> {
    let r: CommitReport = g.client.commit(vault, edits, deletes).await?;
    Ok(ItemSaved {
        item_id: id.to_b64url(),
        revision: revision(&g.client, &vault, &id),
        notes: r.notes.iter().map(note).collect(),
    })
}

/// The FFI list entry: the shared IPC summary plus the icon key (data-model §17).
fn with_icon(s: ipc::ItemSummary, ov: &Overview) -> ItemSummary {
    let mut out = ItemSummary::from(s);
    out.icon_key = match &ov.body {
        OverviewBody::Login(l) => icon_key(l),
        _ => None,
    };
    out
}

fn summaries(c: &CoreClient, filter: &ipc::ItemFilter) -> Result<Vec<ItemSummary>> {
    unlocked(c)?;
    let mut out = Vec::new();
    for v in c.vault_ids() {
        let view = c.vault(&v)?;
        for (id, ov) in c.overviews(&v)? {
            let rev = view.records.get(&id).map_or(0, |r| r.revision);
            if let Some(s) = model::summary(v, id, rev, &ov).filter(|s| model::matches(s, filter)) {
                out.push(with_icon(s, &ov));
            }
        }
    }
    out.sort_by_key(|a| a.title.to_lowercase());
    Ok(out)
}

/// What [`VaultClient::fill_candidates`] found.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FillCandidates {
    /// The matcher's ranked answer (ids, tiers, flags).
    pub outcome: MatchOutcome,
    /// Summaries of every item named in `outcome` (matches first, then siblings), for the picker.
    pub items: Vec<ItemSummary>,
}

/// A login's credentials for a fill. Secrets: hand them to the platform's fill API and drop them.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FillCredential {
    /// Username.
    pub username: Option<String>,
    /// Password.
    pub password: Option<String>,
    /// The current TOTP code, when the login has one.
    pub otp: Option<OtpCode>,
}

/// One entry for the platform's credential index (iOS `ASCredentialIdentityStore`, Android inline
/// suggestions): site or app + username, allowed on the device by D20/D45. No secret.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CredentialIdentity {
    /// Item id (the record identifier).
    pub item_id: String,
    /// Title.
    pub title: String,
    /// Username.
    pub username: String,
    /// The URL entry (`mode` says how it matches; `android_app` = a package).
    pub rule: UrlRule,
    /// The item is D24-sensitive: never register it for suggestions without a prompt
    /// (url-matching §7.3; Android inline suggestions likewise).
    pub sensitive: bool,
}

// --- import ---------------------------------------------------------------------------------------

/// The export formats the importer reads (rotation-agent §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CsvFormat {
    /// Microsoft Edge (Chromium) CSV.
    Edge,
    /// Apple Passwords / Safari CSV.
    Apple,
    /// Bitwarden CSV.
    Bitwarden,
    /// 1Password 8 CSV.
    OnePassword,
    /// KeePassXC CSV.
    KeePassXc,
    /// KeePass 2 "KeePass CSV (1.x)".
    KeePass2,
    /// Firefox CSV.
    Firefox,
}

impl From<ImportFormat> for CsvFormat {
    fn from(f: ImportFormat) -> Self {
        match f {
            ImportFormat::Edge => Self::Edge,
            ImportFormat::Apple => Self::Apple,
            ImportFormat::Bitwarden => Self::Bitwarden,
            ImportFormat::OnePassword => Self::OnePassword,
            ImportFormat::KeePassXc => Self::KeePassXc,
            ImportFormat::KeePass2 => Self::KeePass2,
            ImportFormat::Firefox => Self::Firefox,
        }
    }
}

/// How a conflicting row is resolved (rotation-agent §1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ImportResolution {
    /// Keep the vault's password; the imported one goes to history (default).
    KeepVault,
    /// Take the imported password; the vault's goes to history.
    Replace,
    /// Keep both: the row becomes a new item.
    KeepBoth,
}

/// One planned outcome.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportEntryInfo {
    /// Index (for choices and skips).
    pub index: u32,
    /// Title.
    pub title: String,
    /// Username.
    pub username: Option<String>,
    /// First URL or package.
    pub url: Option<String>,
    /// `create`, `duplicate` (skipped), `conflict`.
    pub action: String,
    /// Warnings for people.
    pub warnings: Vec<String>,
    /// File rows (header = 1).
    pub rows: Vec<u32>,
    /// The vault item it matches.
    pub vault_item_id: Option<String>,
    /// Its title.
    pub vault_item_title: Option<String>,
    /// The row has a password.
    pub password_present: bool,
    /// The row has a one-time code.
    pub has_otp: bool,
    /// The row has notes.
    pub has_notes: bool,
    /// Conflicts: the current choice.
    pub resolution: Option<ImportResolution>,
    /// Conflicts kept as the vault's: also add the row's URLs.
    pub add_urls: bool,
    /// Rows of the export that disagree with each other.
    pub export_conflict_group: Option<u32>,
    /// Rows sharing a password.
    pub reuse_group: Option<u32>,
    /// The row has custom fields (stored as hidden ones).
    pub has_fields: bool,
    /// Archived in the source: a new item is created archived.
    pub archived: bool,
}

/// A row not imported.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportSkippedRow {
    /// Row (header = 1).
    pub row: u32,
    /// Why, for people.
    pub reason: String,
    /// It had a one-time code.
    pub had_otp: bool,
    /// It had notes.
    pub had_notes: bool,
    /// It had custom fields.
    pub had_fields: bool,
}

/// A planned import (nothing written yet). The export file is plaintext: tell the user to delete it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportPlanInfo {
    /// Id for [`VaultClient::import_resolve`] / [`VaultClient::import_apply`].
    pub plan_id: u64,
    /// Planned entries.
    pub entries: Vec<ImportEntryInfo>,
    /// Data rows in the file.
    pub rows: u32,
    /// Rows not imported.
    pub not_imported: Vec<ImportSkippedRow>,
    /// Columns that aren't imported.
    pub extra_columns: Vec<String>,
    /// The format found in the file's header.
    pub format: CsvFormat,
}

/// One conflict choice.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportChoice {
    /// [`ImportEntryInfo::index`].
    pub index: u32,
    /// Resolution.
    pub resolution: ImportResolution,
    /// With `KeepVault`: also add the row's URLs.
    pub add_urls: bool,
}

/// What an applied import did.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportApplied {
    /// New items.
    pub created: u32,
    /// Items changed.
    pub updated: u32,
    /// Rows skipped (by choice or not importable).
    pub skipped: u32,
}

fn u32c(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn flag_text(k: FlagKind) -> &'static str {
    match k {
        FlagKind::Untitled => "no URL or title: imported as \"Untitled\"",
        FlagKind::InvalidUrl => "the URL is not valid: imported without it (never filled)",
        FlagKind::AndroidAppUnpinned => {
            "Android app without a pinned signing certificate: pin it before use"
        }
        FlagKind::UnparsedOtp => "the one-time code did not parse: kept in a hidden field",
        FlagKind::OtpConflict => "merged rows had different one-time codes",
        FlagKind::OtpDropped => "a one-time code was dropped (too many)",
        FlagKind::TitleTruncated => "the title was cut to 256 characters",
        FlagKind::NotesTruncated => "a note was dropped (merged notes too long)",
        FlagKind::UrlUserinfoRemoved => {
            "the URL held a user name or password, which was removed (it was in the export too)"
        }
        FlagKind::UrlsDropped => "some URLs were left out (too many for one login)",
        FlagKind::TagsCut => "a tag was cut to 64 characters or left out (more than 32)",
        FlagKind::FieldsDropped => "a custom field was dropped (too many)",
        FlagKind::OlderPassword => "an older password of the same login: kept in its history",
        _ => "flagged",
    }
}

fn reason_text(r: NotImportedReason) -> String {
    match r {
        NotImportedReason::NoPassword => "no password (passkey or federated sign-in)".into(),
        NotImportedReason::PasskeyOrNoPassword => {
            "passkey or no password: re-create the passkey in Password Vault".into()
        }
        NotImportedReason::CellTooLarge { column } => format!("{column} is too large"),
        NotImportedReason::NotALogin => {
            "not a login (a note, card or identity): only logins are imported".into()
        }
        NotImportedReason::InRecycleBin => "in the recycle bin".into(),
        NotImportedReason::BrowserInternal => {
            "Firefox's own account entry, not a website login".into()
        }
        _ => "not imported".into(),
    }
}

fn resolution(r: ConflictResolution) -> ImportResolution {
    match r {
        ConflictResolution::KeepVault => ImportResolution::KeepVault,
        ConflictResolution::Replace => ImportResolution::Replace,
        ConflictResolution::KeepBoth => ImportResolution::KeepBoth,
    }
}

fn plan_info(
    c: &CoreClient,
    vault: &VaultId,
    plan_id: u64,
    plan: &pvault_core::import::ImportPlan,
) -> Result<ImportPlanInfo> {
    let titles: HashMap<ItemId, String> = c
        .overviews(vault)?
        .into_iter()
        .map(|(id, o)| (id, o.common.title))
        .collect();
    let entries = plan
        .entries
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let p = e.incoming();
            let (action, res, add_urls) = match e {
                PlanEntry::New(_) => ("create", None, false),
                PlanEntry::Duplicate { .. } => ("duplicate", None, false),
                PlanEntry::Conflict {
                    resolution: r,
                    add_urls,
                    ..
                } => ("conflict", Some(resolution(*r)), *add_urls),
            };
            let vi = e.vault_item();
            ImportEntryInfo {
                index: u32c(i),
                title: p.title.clone(),
                username: p.username.clone(),
                url: p.urls.iter().find_map(|u| match u {
                    UrlEntry::Web(w) => Some(w.value.clone()),
                    UrlEntry::AndroidApp(a) => Some(a.package.clone()),
                    UrlEntry::Raw(_) => None,
                }),
                action: action.to_owned(),
                warnings: p
                    .flags
                    .iter()
                    .map(|f| format!("row {}: {}", f.row, flag_text(f.kind)))
                    .collect(),
                rows: p.rows.clone(),
                vault_item_id: vi.map(|i| i.to_b64url()),
                vault_item_title: vi.and_then(|i| titles.get(&i).cloned()),
                password_present: !p.password.is_empty(),
                has_otp: p.totp_seed_exposed(),
                has_notes: p.notes.is_some(),
                resolution: res,
                add_urls,
                export_conflict_group: p.export_conflict_group,
                reuse_group: p.reuse_group,
                has_fields: !p.fields.is_empty(),
                archived: p.archived,
            }
        })
        .collect();
    Ok(ImportPlanInfo {
        plan_id,
        entries,
        rows: u32c(plan.rows),
        not_imported: plan
            .not_imported
            .iter()
            .map(|n| ImportSkippedRow {
                row: n.row,
                reason: reason_text(n.reason),
                had_otp: n.had_otp,
                had_notes: n.had_notes,
                had_fields: n.had_fields,
            })
            .collect(),
        extra_columns: plan.extra_columns.clone(),
        format: plan.format.into(),
    })
}

#[uniffi::export]
impl VaultClient {
    /// The vaults.
    pub async fn vaults(&self) -> Result<Vec<VaultInfo>> {
        self.op(|g| async move {
            let c = &g.client;
            unlocked(c)?;
            let mut out = Vec::new();
            for v in c.vault_ids() {
                let view = c.vault(&v)?;
                let ovs = c.overviews(&v)?;
                let name = ovs
                    .iter()
                    .find(|(_, o)| matches!(o.body, OverviewBody::VaultSettings(_)))
                    .map(|(_, o)| o.common.title.clone())
                    .unwrap_or_default();
                let items = ovs
                    .iter()
                    .filter(|(_, o)| {
                        model::kind_name(&o.body).is_some() && o.common.trashed_at.is_none()
                    })
                    .count();
                out.push(VaultInfo {
                    vault_id: v.to_b64url(),
                    name,
                    role: view.role.clone(),
                    item_count: u32c(items),
                });
            }
            Ok(out)
        })
        .await
    }

    /// Creates a vault named `name`; returns its id.
    pub async fn create_vault(&self, name: String) -> Result<String> {
        self.op(move |mut g| async move { Ok(g.client.create_vault(&name).await?.to_b64url()) })
            .await
    }

    /// The items passing `filter`, sorted by title. No secrets.
    pub async fn items(&self, filter: ItemFilter) -> Result<Vec<ItemSummary>> {
        self.op(move |g| async move { summaries(&g.client, &filter.into()) })
            .await
    }

    /// One item: summary, fields (concealed values left out) and attachments. Keeps nothing
    /// decrypted after the call (review P78A-8); an editor calls [`begin_edit`](Self::begin_edit).
    pub async fn item(&self, item_id: String) -> Result<ItemDetail> {
        let id = item_id_of(&item_id)?;
        self.op(move |g| async move {
            let v = locate(&g.client, &id)?;
            let (ov, det) = g.client.item(&v, &id)?;
            let rev = revision(&g.client, &v, &id);
            let s = model::summary(v, id, rev, &ov).ok_or_else(|| not_found("item"))?;
            Ok(ItemDetail {
                summary: with_icon(s, &ov),
                fields: model::field_views(&ov, &det)
                    .into_iter()
                    .map(Into::into)
                    .collect(),
                attachments: model::attachment_views(&det)
                    .into_iter()
                    .map(Into::into)
                    .collect(),
            })
        })
        .await
    }

    /// One field's value: the user asked to see, copy or fill it. A **secret**: show it, put it on
    /// the clipboard (marked sensitive, cleared after 30 s, D22) or fill it, then drop it; never log
    /// it. On a `sensitive` item (D24) every field but `username` needs a
    /// [`SensitivePurpose::Reveal`] proof first (`reauth_required` otherwise; module docs of
    /// `sensitive` / README "D24"). Field ids: `username`, `password`, `notes`, `history:<n>`,
    /// `cf:<id>`, …; `otp` is refused before any gate (codes, never seeds: D112, TM-R61; use
    /// [`Self::otp_code`]).
    pub async fn reveal_field(&self, item_id: String, field_id: String) -> Result<String> {
        let id = item_id_of(&item_id)?;
        self.op(move |g| async move {
            let v = locate(&g.client, &id)?;
            if field_id == kinds::OTP {
                Err(model::seed_refused())?;
            }
            let (ov, det) = g.client.item(&v, &id)?;
            if field_id != kinds::USERNAME {
                g.gate()
                    .require(id, SensitivePurpose::Reveal, ov.common.sensitive)?;
            }
            let value = model::reveal_field(&ov, &det, &field_id)?;
            Ok(value.expose_secret().to_owned())
        })
        .await
    }

    /// The current TOTP code of a login (same gate as a reveal: [`SensitivePurpose::Reveal`]).
    pub async fn otp_code(&self, item_id: String) -> Result<OtpCode> {
        let id = item_id_of(&item_id)?;
        self.op(move |g| async move {
            let v = locate(&g.client, &id)?;
            let (ov, det) = g.client.item(&v, &id)?;
            g.gate()
                .require(id, SensitivePurpose::Reveal, ov.common.sensitive)?;
            let (code, period, left) = model::otp_code(&det, now_ms() / 1000)?;
            Ok(OtpCode {
                code: code.expose_secret().to_owned(),
                period,
                seconds_remaining: left,
            })
        })
        .await
    }

    /// Opens an editor on `item_id`: returns the revision to pass to
    /// [`update_item`](Self::update_item) and keeps that revision's base so a save after a remote
    /// change can merge (api.md §5.5). At most 4 open editors (oldest dropped); the base is dropped
    /// on save, on [`end_edit`](Self::end_edit) and on lock. A sensitive item keeps no base (crypto
    /// §10): a save after a remote change then answers `conflict` (reopen it).
    pub async fn begin_edit(&self, item_id: String) -> Result<u64> {
        let id = item_id_of(&item_id)?;
        self.op(move |mut g| async move {
            let v = locate(&g.client, &id)?;
            let (ov, _) = g.client.item(&v, &id)?;
            let rev = revision(&g.client, &v, &id);
            g.drop_base(&id);
            if !ov.common.sensitive {
                let base = g.client.edit_base(&v, &id)?;
                g.remember_base(id, rev, base);
            }
            Ok(rev)
        })
        .await
    }

    /// Closes an editor without saving: drops its base.
    pub async fn end_edit(&self, item_id: String) -> Result<()> {
        let id = item_id_of(&item_id)?;
        self.op(move |mut g| async move {
            g.drop_base(&id);
            Ok(())
        })
        .await
    }

    /// Creates an item in `vault_id`.
    pub async fn create_item(&self, vault_id: String, draft: ItemDraft) -> Result<ItemSaved> {
        let v = self::vault_id(&vault_id)?;
        self.op(move |mut g| async move {
            let now = now_ms();
            let draft = ipc::ItemDraft::from(draft);
            let (mut ov, mut det) = model::new_parts(&draft.kind, now)?;
            model::apply_draft(&mut ov, &mut det, draft, now)?;
            let edit = ItemEdit::new_item(v, &ov, &det)?;
            let id = edit.item_id;
            commit(&mut g, v, id, vec![edit], vec![]).await
        })
        .await
    }

    /// Saves an edit of an item opened at `base_revision` (from its summary). If the item moved on
    /// in the meantime and the editor was opened with [`begin_edit`](Self::begin_edit), core merges
    /// (api.md §5.5) and the result's `notes` say what happened; an edit whose base is no longer
    /// known fails with `Conflict` (`conflict`): open it again. Clearing `sensitive` on an item
    /// that is sensitive now needs a [`SensitivePurpose::Unprotect`] proof (D24, P3A-5 / P78A-1).
    pub async fn update_item(
        &self,
        item_id: String,
        base_revision: u64,
        draft: ItemDraft,
    ) -> Result<ItemSaved> {
        let id = item_id_of(&item_id)?;
        self.op(move |mut g| async move {
            let now = now_ms();
            let v = locate(&g.client, &id)?;
            if draft.sensitive == Some(false) {
                let (ov, _) = g.client.item(&v, &id)?;
                g.gate()
                    .require(id, SensitivePurpose::Unprotect, ov.common.sensitive)?;
            }
            let current = g.client.edit_base(&v, &id)?;
            let base = if current.revision() == base_revision {
                g.drop_base(&id);
                current
            } else {
                let pos = g
                    .bases
                    .iter()
                    .position(|(i, r, _)| *i == id && *r == base_revision)
                    .ok_or_else(|| PvaultError::Conflict {
                        code: "conflict".into(),
                        detail: "the item changed since it was opened; open it again".into(),
                    })?;
                g.bases
                    .remove(pos)
                    .map(|(_, _, b)| b)
                    .ok_or_else(|| PvaultError::internal("edit base"))?
            };
            let (mut ov, mut det) = base.parts()?;
            model::apply_draft(&mut ov, &mut det, draft.into(), now)?;
            let edit = ItemEdit::update(base, &ov, &det)?;
            commit(&mut g, v, id, vec![edit], vec![]).await
        })
        .await
    }

    /// Moves an item to the trash.
    pub async fn trash_item(&self, item_id: String) -> Result<()> {
        let id = item_id_of(&item_id)?;
        self.op(move |mut g| async move {
            let v = locate(&g.client, &id)?;
            g.client.trash(v, id).await?;
            Ok(())
        })
        .await
    }

    /// Takes an item out of the trash.
    pub async fn restore_item(&self, item_id: String) -> Result<()> {
        let id = item_id_of(&item_id)?;
        self.op(move |mut g| async move {
            let v = locate(&g.client, &id)?;
            g.client.untrash(v, id).await?;
            Ok(())
        })
        .await
    }

    /// Deletes a trashed item for good (a purge, api.md §5.4; the server drops its attachments).
    pub async fn delete_item(&self, item_id: String) -> Result<()> {
        let id = item_id_of(&item_id)?;
        self.op(move |mut g| async move {
            let v = locate(&g.client, &id)?;
            let (ov, _) = g.client.item(&v, &id)?;
            if ov.common.trashed_at.is_none() {
                return Err(PvaultError::bad("only an item in the trash can be deleted"));
            }
            g.client.purge(v, vec![id]).await?;
            Ok(())
        })
        .await
    }

    /// A login's password history, newest first, without the passwords (reveal `history:<index>`).
    pub async fn password_history(&self, item_id: String) -> Result<Vec<PasswordHistoryEntry>> {
        let id = item_id_of(&item_id)?;
        self.op(move |g| async move {
            let v = locate(&g.client, &id)?;
            let (_, det) = g.client.item(&v, &id)?;
            Ok(model::history_views(&det)?
                .into_iter()
                .map(Into::into)
                .collect())
        })
        .await
    }

    /// Encrypts `content` and uploads it as a new attachment of the item (crypto §6), then saves the
    /// item. `content` is read once and dropped (it crosses as bytes; the app wipes its copy).
    pub async fn add_attachment(
        &self,
        item_id: String,
        name: String,
        mime: String,
        content: Vec<u8>,
    ) -> Result<ItemSaved> {
        let id = item_id_of(&item_id)?;
        let content = SecretBytes::from_vec(content);
        self.op(move |mut g| async move {
            let v = locate(&g.client, &id)?;
            let base = g.client.edit_base(&v, &id)?;
            let (mut ov, mut det) = base.parts()?;
            let mime = if mime.trim().is_empty() {
                "application/octet-stream".to_owned()
            } else {
                mime
            };
            let upload =
                g.client
                    .prepare_attachment(v, id, &name, &mime, content.expose_secret())?;
            drop(content);
            g.client.upload_attachment(&upload).await?;
            let att = upload.reference.attachment_id;
            det.common.attachments.push(upload.into_reference());
            ov.common.attachment_count = Some(det.common.attachments.len() as u64);
            ov.common.updated_at = now_ms();
            let ids: Vec<AttachmentId> = det
                .common
                .attachments
                .iter()
                .map(|a| a.attachment_id)
                .collect();
            let edit = ItemEdit::update(base, &ov, &det)?.with_attachments(ids);
            match commit(&mut g, v, id, vec![edit], vec![]).await {
                Ok(s) => Ok(s),
                Err(e) => {
                    // An upload no commit linked: the server drops it after 24 h anyway.
                    let _ = g.client.abort_attachment(att).await;
                    Err(e)
                }
            }
        })
        .await
    }

    /// Downloads and decrypts an attachment (checks its hash and authentication, crypto §6). A
    /// **secret**: show or share it from memory; don't write it to disk unless the user exports it.
    /// A sensitive item's attachment needs a [`SensitivePurpose::Reveal`] proof.
    pub async fn read_attachment(&self, item_id: String, attachment_id: String) -> Result<Vec<u8>> {
        let id = item_id_of(&item_id)?;
        let att = parse_id(&attachment_id, "attachment_id", AttachmentId::from_b64url)?;
        self.op(move |mut g| async move {
            let v = locate(&g.client, &id)?;
            let (ov, det) = g.client.item(&v, &id)?;
            g.gate()
                .require(id, SensitivePurpose::Reveal, ov.common.sensitive)?;
            let reference = det
                .common
                .attachments
                .iter()
                .find(|a| a.attachment_id == att)
                .ok_or_else(|| not_found("attachment"))?;
            let plain = g.client.download_attachment(v, id, reference).await?;
            Ok(plain.expose_secret().to_vec())
        })
        .await
    }

    /// Removes an attachment from an item.
    pub async fn remove_attachment(
        &self,
        item_id: String,
        attachment_id: String,
    ) -> Result<ItemSaved> {
        let id = item_id_of(&item_id)?;
        let att = parse_id(&attachment_id, "attachment_id", AttachmentId::from_b64url)?;
        self.op(move |mut g| async move {
            let v = locate(&g.client, &id)?;
            let base = g.client.edit_base(&v, &id)?;
            let (mut ov, mut det) = base.parts()?;
            let before = det.common.attachments.len();
            det.common.attachments.retain(|a| a.attachment_id != att);
            if det.common.attachments.len() == before {
                return Err(not_found("attachment"));
            }
            let n = det.common.attachments.len() as u64;
            ov.common.attachment_count = (n > 0).then_some(n);
            ov.common.updated_at = now_ms();
            let ids = det
                .common
                .attachments
                .iter()
                .map(|a| a.attachment_id)
                .collect();
            let edit = ItemEdit::update(base, &ov, &det)?.with_attachments(ids);
            commit(&mut g, v, id, vec![edit], vec![]).await
        })
        .await
    }

    /// The logins that may be offered for `context` (a web page, an Android app, an iOS service
    /// identifier), ranked by the core matcher (url-matching.md, D7 exact host by default).
    /// Respect the flags: `copy_only` never fills, siblings never fill automatically.
    pub async fn fill_candidates(&self, context: MatchContext) -> Result<FillCandidates> {
        let ctx = context.core()?;
        self.op(move |g| async move {
            let c = &g.client;
            unlocked(c)?;
            let mut urls = Vec::new();
            let mut sums: HashMap<ItemId, ItemSummary> = HashMap::new();
            for v in c.vault_ids() {
                let view = c.vault(&v)?;
                for (id, ov) in c.overviews(&v)? {
                    if let Some(u) = ItemUrls::from_overview(id, &ov, None) {
                        urls.push(u);
                        let rev = view.records.get(&id).map_or(0, |r| r.revision);
                        if let Some(s) = model::summary(v, id, rev, &ov) {
                            sums.insert(id, with_icon(s, &ov));
                        }
                    }
                }
            }
            let r = Matcher::new(MatcherConfig::bundled()).match_items(&urls, &ctx);
            let items = r
                .matches
                .iter()
                .map(|m| m.item_id)
                .chain(r.siblings.iter().map(|s| s.item_id))
                .filter_map(|id| sums.get(&id).cloned())
                .collect();
            Ok(FillCandidates {
                outcome: outcome(&r),
                items,
            })
        })
        .await
    }

    /// A login's username, password and current TOTP code for a fill the user chose. **Secrets**:
    /// fill them and drop them. A sensitive item needs a [`SensitivePurpose::Fill`] proof (D24).
    pub async fn fill_credential(&self, item_id: String) -> Result<FillCredential> {
        let id = item_id_of(&item_id)?;
        self.op(move |g| async move {
            let v = locate(&g.client, &id)?;
            let (ov, det) = g.client.item(&v, &id)?;
            if !ov.fill_eligible() || !det.fill_eligible() {
                return Err(PvaultError::bad("this item can't be filled"));
            }
            g.gate()
                .require(id, SensitivePurpose::Fill, ov.common.sensitive)?;
            let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&ov.body, &det.body) else {
                return Err(PvaultError::bad("only logins are filled"));
            };
            let otp = match model::otp_code(&det, now_ms() / 1000) {
                Ok((code, period, left)) => Some(OtpCode {
                    code: code.expose_secret().to_owned(),
                    period,
                    seconds_remaining: left,
                }),
                Err(_) => None,
            };
            Ok(FillCredential {
                username: lo.username.clone(),
                password: ld.password.as_ref().map(|p| p.expose_secret().to_owned()),
                otp,
            })
        })
        .await
    }

    /// The site/app + username index for the platform (iOS `ASCredentialIdentityStore`, Android
    /// inline suggestions; D20, D45): one entry per URL rule of every fillable login with a
    /// username. No secrets. Replace the platform's whole index with it after each sync, and clear
    /// it when the account is signed out. **iOS**: register only what
    /// [`ios_quicktype_identities`](crate::ios_quicktype_identities) keeps (url-matching §7.3).
    /// No `last_used` (the core's login overview has no per-item last-use time).
    pub async fn credential_identities(&self) -> Result<Vec<CredentialIdentity>> {
        self.op(|g| async move {
            let c = &g.client;
            unlocked(c)?;
            let mut out = Vec::new();
            for v in c.vault_ids() {
                for (id, ov) in c.overviews(&v)? {
                    if !ov.fill_eligible() {
                        continue;
                    }
                    let OverviewBody::Login(lo) = &ov.body else {
                        continue;
                    };
                    let Some(user) = lo.username.as_ref().filter(|u| !u.is_empty()) else {
                        continue;
                    };
                    let rev = c.vault(&v)?.records.get(&id).map_or(0, |r| r.revision);
                    let Some(s) = model::summary(v, id, rev, &ov) else {
                        continue;
                    };
                    for rule in s.url_entries.into_iter().filter(|u| u.mode != "never") {
                        out.push(CredentialIdentity {
                            item_id: id.to_b64url(),
                            title: ov.common.title.clone(),
                            username: user.clone(),
                            rule: rule.into(),
                            sensitive: ov.common.sensitive,
                        });
                    }
                }
            }
            Ok(out)
        })
        .await
    }

    /// Reads a CSV export (any [`CsvFormat`]) and plans its import into `vault_id` (rotation-agent
    /// §1): nothing is written yet. `format`: the one the file must have; `None` tells it from the
    /// header. `csv` is plaintext secrets: read the file into memory, pass it, and have the user delete the file afterwards.
    pub async fn import_plan(
        &self,
        vault_id: String,
        csv: Vec<u8>,
        format: Option<CsvFormat>,
    ) -> Result<ImportPlanInfo> {
        let v = self::vault_id(&vault_id)?;
        if csv.len() > MAX_IMPORT_BYTES {
            return Err(PvaultError::bad("the export file is too large"));
        }
        let bytes = SecretBytes::from_vec(csv);
        let plan_id = self.next_plan.fetch_add(1, Ordering::Relaxed);
        self.op(move |mut g| async move {
            let parsed = parse_csv(bytes, TextEncoding::Utf8)
                .map_err(|e| PvaultError::invalid(e.code(), e.to_string()))?;
            if format.is_some_and(|f| f != parsed.format().into()) {
                return Err(PvaultError::bad(format!(
                    "the file is not in the chosen format: it is a {} export",
                    parsed.format().name()
                )));
            }
            let plan = {
                let c = &g.client;
                unlocked(c)?;
                let ovs = c.overviews(&v)?;
                let dets = ovs
                    .iter()
                    .map(|(id, _)| c.item(&v, id).map(|x| x.1))
                    .collect::<core::result::Result<Vec<_>, _>>()?;
                let logins: Vec<VaultLogin<'_>> = ovs
                    .iter()
                    .zip(&dets)
                    .filter_map(|((id, o), d)| match (&o.body, &d.body) {
                        (OverviewBody::Login(lo), DetailsBody::Login(ld))
                            if o.common.trashed_at.is_none() =>
                        {
                            Some(VaultLogin {
                                id: *id,
                                title: &o.common.title,
                                urls: &lo.urls,
                                username: lo.username.as_deref(),
                                password: ld.password.as_ref(),
                            })
                        }
                        _ => None,
                    })
                    .collect();
                build_plan(parsed, &logins, &mut OsRng).map_err(|_| PvaultError::internal("rng"))?
            };
            let info = plan_info(&g.client, &v, plan_id, &plan)?;
            g.imports.insert(plan_id, (v, plan));
            Ok(info)
        })
        .await
    }

    /// Sets conflict choices on a planned import; returns the updated plan.
    pub async fn import_resolve(
        &self,
        plan_id: u64,
        choices: Vec<ImportChoice>,
    ) -> Result<ImportPlanInfo> {
        self.op(move |mut g| async move {
            let g = &mut *g;
            let (v, plan) = g
                .imports
                .get_mut(&plan_id)
                .ok_or_else(|| not_found("import plan"))?;
            let mut set = Vec::new();
            for ch in &choices {
                let i = ch.index as usize;
                match plan.entries.get(i) {
                    Some(PlanEntry::Conflict { .. }) => {}
                    Some(_) => {
                        return Err(PvaultError::bad(format!(
                            "entry {} is not a conflict",
                            ch.index
                        )));
                    }
                    None => return Err(PvaultError::bad(format!("no entry {}", ch.index))),
                }
                let r = match ch.resolution {
                    ImportResolution::KeepVault => ConflictResolution::KeepVault,
                    ImportResolution::Replace => ConflictResolution::Replace,
                    ImportResolution::KeepBoth => ConflictResolution::KeepBoth,
                };
                set.push((i, r, ch.add_urls && r == ConflictResolution::KeepVault));
            }
            for (i, r, urls) in set {
                if let Some(PlanEntry::Conflict {
                    resolution,
                    add_urls,
                    ..
                }) = plan.entries.get_mut(i)
                {
                    *resolution = r;
                    *add_urls = urls;
                }
            }
            plan_info(&g.client, v, plan_id, plan)
        })
        .await
    }

    /// Applies a planned import (each chunk of ≤ 200 items is its own atomic commit; resumable by
    /// planning again). `skip`: entry indexes not to import.
    pub async fn import_apply(&self, plan_id: u64, skip: Vec<u32>) -> Result<ImportApplied> {
        self.op(move |mut g| async move {
            let (v, mut plan) = g
                .imports
                .remove(&plan_id)
                .ok_or_else(|| not_found("import plan"))?;
            let not_imported = plan.not_imported.len();
            let mut skipped = 0usize;
            let mut i = 0u32;
            plan.entries.retain(|_| {
                let keep = !skip.contains(&i);
                i += 1;
                if !keep {
                    skipped += 1;
                }
                keep
            });
            let created = plan
                .entries
                .iter()
                .filter(|e| e.new_item().is_some())
                .count();
            let updated = plan
                .entries
                .iter()
                .filter(|e| e.vault_item().is_some() && e.new_item().is_none())
                .count();
            g.client.commit_import(v, &plan).await?;
            Ok(ImportApplied {
                created: u32c(created),
                updated: u32c(updated),
                skipped: u32c(skipped + not_imported),
            })
        })
        .await
    }
}

pub(crate) fn item_id_of(s: &str) -> Result<ItemId> {
    item_id(s)
}

/// The built-in item kinds an app can create (`ItemDraft::kind`).
#[uniffi::export]
pub fn item_kinds() -> Vec<String> {
    [
        kinds::LOGIN,
        kinds::SECURE_NOTE,
        kinds::CARD,
        kinds::IDENTITY,
        kinds::SSH_KEY,
        kinds::KEYRING_SECRET,
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// One field of a new item's form ([`item_template`]).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TemplateField {
    /// The draft `kind` (an `ipc::kinds` built-in name: `username`, `number`, …).
    pub kind: String,
    /// Label for the form.
    pub label: String,
    /// Initial value (`""` for most; the ssh agent options start at their defaults).
    pub value: String,
    /// Mask it in the form (a secure field).
    pub concealed: bool,
    /// A multi-line value (note body, private key).
    pub multiline: bool,
}

// COPIED from `crates/pvault-desktop/src/screens/items/edit.rs` (`template`, `concealed_kind`,
// `multiline_kind`) so the mobile forms offer exactly the desktop's fields; plus the login's `otp`
// and the keyring secret, which the desktop doesn't create. Keep in sync.
fn template_fields(kind: &str) -> Vec<(&'static str, &'static str, &'static str)> {
    match kind {
        kinds::LOGIN => vec![
            ("Username", kinds::USERNAME, ""),
            ("Password", kinds::PASSWORD, ""),
            ("One-time code (otpauth://)", kinds::OTP, ""),
        ],
        kinds::SECURE_NOTE => vec![("Note", kinds::NOTE_BODY, "")],
        kinds::CARD => vec![
            ("Cardholder", kinds::CARD_HOLDER, ""),
            ("Number", kinds::CARD_NUMBER, ""),
            ("Expiry month (1–12)", kinds::CARD_EXP_MONTH, ""),
            ("Expiry year", kinds::CARD_EXP_YEAR, ""),
            ("Security code", kinds::CARD_CVV, ""),
            ("PIN", kinds::CARD_PIN, ""),
            ("Brand", kinds::CARD_BRAND, ""),
        ],
        kinds::IDENTITY => vec![
            ("Title", kinds::ID_HONORIFIC, ""),
            ("Given name", kinds::ID_GIVEN_NAME, ""),
            ("Middle name", kinds::ID_MIDDLE_NAME, ""),
            ("Family name", kinds::ID_FAMILY_NAME, ""),
            ("Birth date (YYYY-MM-DD)", kinds::ID_BIRTH_DATE, ""),
            ("Email", kinds::ID_EMAIL, ""),
            ("Phone", kinds::ID_PHONE, ""),
            ("Company", kinds::ID_COMPANY, ""),
            ("Address", kinds::ID_ADDRESS_LINE1, ""),
            ("Address line 2", kinds::ID_ADDRESS_LINE2, ""),
            ("City", kinds::ID_CITY, ""),
            ("Region", kinds::ID_REGION, ""),
            ("Postal code", kinds::ID_POSTAL_CODE, ""),
            ("Country (2 letters)", kinds::ID_COUNTRY, ""),
            ("National id", kinds::ID_NATIONAL_ID, ""),
            ("Passport number", kinds::ID_PASSPORT_NO, ""),
            ("Driving licence", kinds::ID_LICENCE_NO, ""),
        ],
        kinds::SSH_KEY => vec![
            ("Private key (OpenSSH)", kinds::SSH_PRIVATE_KEY, ""),
            ("Key passphrase", kinds::SSH_PASSPHRASE, ""),
            ("Comment", kinds::SSH_COMMENT, ""),
            ("Offer to ssh-agent", kinds::SSH_AGENT_EXPOSE, "true"),
            ("Approve", kinds::SSH_AGENT_CONFIRM, "each_use"),
            (
                "Allow forwarded agents",
                kinds::SSH_AGENT_ALLOW_FORWARDED,
                "false",
            ),
        ],
        kinds::KEYRING_SECRET => vec![("Secret", kinds::KEYRING_SECRET_VALUE, "")],
        _ => Vec::new(),
    }
}

fn concealed_kind(kind: &str) -> bool {
    matches!(
        kind,
        kinds::PASSWORD
            | kinds::OTP
            | kinds::NOTE_BODY
            | kinds::CARD_NUMBER
            | kinds::CARD_CVV
            | kinds::CARD_PIN
            | kinds::SSH_PRIVATE_KEY
            | kinds::SSH_PASSPHRASE
            | kinds::KEYRING_SECRET_VALUE
            | kinds::CUSTOM_HIDDEN
            | kinds::ID_NATIONAL_ID
            | kinds::ID_PASSPORT_NO
            | kinds::ID_LICENCE_NO
    )
}

/// The fields a new item of `kind` starts with (the Linux desktop's form, the same field kinds
/// as `ItemDraft`); empty for a kind that can't be created here. Empty values are left out of the
/// draft when saving.
#[uniffi::export]
pub fn item_template(kind: String) -> Vec<TemplateField> {
    template_fields(&kind)
        .into_iter()
        .map(|(label, k, value)| TemplateField {
            kind: k.to_owned(),
            label: label.to_owned(),
            value: value.to_owned(),
            concealed: concealed_kind(k),
            multiline: matches!(k, kinds::NOTE_BODY | kinds::SSH_PRIVATE_KEY),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_creatable_kind_has_a_template() {
        for k in item_kinds() {
            let t = item_template(k.clone());
            assert!(!t.is_empty(), "{k}");
            assert!(model::new_parts(&k, 0).is_ok(), "{k}");
        }
        let login = item_template("login".into());
        assert!(login.iter().any(|f| f.kind == "password" && f.concealed));
        assert!(login.iter().any(|f| f.kind == "username" && !f.concealed));
        assert!(item_template("nope".into()).is_empty());
    }
}
