//! The authenticator and in-app passkey management over the unlocked vault (Phase AP, D111;
//! data-model.md §21, api.md §22): what the daemon (`OtpList`, `OtpHotpNext`, `MigrationPreview` /
//! `MigrationApply`, `PasskeyList` / `PasskeyRename` / `PasskeyDelete`) and the web viewer
//! (`otpList()`, `passkeys(itemId)`) call, so no client reimplements it.
//!
//! - **Codes, never seeds** (AP-D1, TM-R61): every function here returns codes or metadata; none
//!   returns a stored seed or key.
//! - **HOTP** (audit C6): the counter is written first and the code computed only for a committed
//!   counter; after a concurrent change the step is retried from the merged (higher) counter.
//! - **Passkeys** (§21.1–21.3): rename sets `label` only; delete removes the reference and the
//!   secret in one write; `last_used_at` is written at most once per passkey per UTC day. The D66
//!   user verification and the confirmation a delete needs are the caller's (TM-R65).
//! - Sensitive items (D24): HOTP steps, renames and deletes need `reauth`; [`Client::otp_list`]
//!   lists them without a code.

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::items::{CommitNote, CommitReport, ItemEdit};
use super::transport::Transport;
use crate::encoding::{ItemId, VaultId};
use crate::import::migration::{MigrationPlan, OtpVaultLogin, build_migration_plan};
use crate::model::{DetailsBody, OtpKind, Overview, OverviewBody};
use crate::otp::{HotpStepError, OtpConfig, hotp_code, hotp_step, totp_seconds_remaining};
use crate::passkey::{self, PasskeyError, PasskeyInfo};
use crate::secret::SecretString;

/// Most attempts of one HOTP step against concurrent changes.
const HOTP_ATTEMPTS: usize = 3;

/// One row of the all-codes list (api.md §22 `OtpList`).
#[derive(Debug)]
pub struct OtpListEntry {
    /// The vault.
    pub vault_id: VaultId,
    /// The login.
    pub item_id: ItemId,
    /// The login's title.
    pub title: String,
    /// The OTP's issuer (`None` for a sensitive login: its details are not opened).
    pub issuer: Option<String>,
    /// The OTP's account label (`None` for a sensitive login).
    pub label: Option<String>,
    /// TOTP or HOTP (the overview's `otp_kind`).
    pub kind: OtpKind,
    /// Code length (`None` for a sensitive login).
    pub digits: Option<u64>,
    /// TOTP period in seconds (`None` for HOTP and a sensitive login).
    pub period: Option<u64>,
    /// The login is sensitive (D24): no code until re-auth.
    pub sensitive: bool,
    /// The current TOTP code: `None` for HOTP, a sensitive login, or an `otp` that can't make a code.
    pub code: Option<SecretString>,
    /// Seconds until `code` changes.
    pub remaining: Option<u32>,
}

/// What [`Client::otp_hotp_next`] returns: the code of a counter that was committed.
#[derive(Debug)]
pub struct HotpNext {
    /// The code.
    pub code: SecretString,
    /// The counter the code is for (the stored counter is now this + 1).
    pub counter: u64,
    /// The commits made (one, more after a concurrent change).
    pub reports: Vec<CommitReport>,
}

/// What [`Client::commit_migration`] did.
#[derive(Debug, Default)]
pub struct MigrationApplied {
    /// New logins.
    pub created: Vec<ItemId>,
    /// Existing logins that got an `otp`.
    pub updated: Vec<ItemId>,
    /// Rows (index into the plan's rows) not written: skipped by choice, already present, or the
    /// login got an `otp` (or went away) since the plan was made.
    pub skipped: Vec<usize>,
    /// The commits (at most 200 puts each).
    pub reports: Vec<CommitReport>,
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// The all-codes list (api §22 `OtpList`, audit C7): every login with an `otp` in every vault,
    /// not archived, not trashed, sorted by title (case-folded). TOTP codes at `unix_time`; HOTP
    /// rows and sensitive (D24) logins without a code.
    pub fn otp_list(&self, unix_time: u64) -> Result<Vec<OtpListEntry>> {
        let mut out = Vec::new();
        for vault_id in self.vault_ids() {
            for (item_id, ov) in self.overviews(&vault_id)? {
                let OverviewBody::Login(lo) = &ov.body else {
                    continue;
                };
                let Some(kind) = lo.otp_kind.clone() else {
                    continue;
                };
                if ov.common.hidden_from_fill() {
                    continue;
                }
                let sensitive = ov.common.details_need_reauth();
                let mut e = OtpListEntry {
                    vault_id,
                    item_id,
                    title: ov.common.title.clone(),
                    issuer: None,
                    label: None,
                    kind,
                    digits: None,
                    period: None,
                    sensitive,
                    code: None,
                    remaining: None,
                };
                if !sensitive {
                    let (_, det) = self.item(&vault_id, &item_id)?;
                    if let DetailsBody::Login(ld) = &det.body
                        && let Some(otp) = &ld.otp
                    {
                        e.issuer = otp.issuer.clone();
                        e.label = otp.label.clone();
                        e.digits = Some(otp.digits);
                        if let Some(cfg) = OtpConfig::from_model(otp)
                            && let crate::otp::OtpKind::Totp { period } = cfg.kind
                        {
                            e.period = Some(u64::from(period.get()));
                            e.code = Some(cfg.code(unix_time));
                            e.remaining = Some(totp_seconds_remaining(period, unix_time));
                        } else if otp.kind == OtpKind::Totp {
                            e.period = Some(otp.period_or_default());
                        }
                    }
                }
                out.push(e);
            }
        }
        out.sort_by_cached_key(|e| (e.title.to_lowercase(), e.item_id));
        Ok(out)
    }

    /// The HOTP step (api §22 `OtpHotpNext`, audit C6): increments the login's `counter` in an item
    /// write and returns the code for the counter only after that write is committed. After a
    /// concurrent change of the item (a merge, a conflict copy) it steps again from the committed,
    /// merged counter (`max` + 1), at most 3 times (`conflict_retries_exhausted`). A sensitive login
    /// needs `reauth` (`reauth_required`).
    pub async fn otp_hotp_next(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        reauth: bool,
    ) -> Result<HotpNext> {
        let mut reports = Vec::new();
        for _ in 0..HOTP_ATTEMPTS {
            let base = self.edit_base(&vault_id, &item_id)?;
            let (mut ov, mut det) = base.parts()?;
            if ov.common.details_need_reauth() && !reauth {
                return Err(HotpStepError::ReauthRequired.into());
            }
            let DetailsBody::Login(ld) = &mut det.body else {
                return Err(HotpStepError::NotHotp.into());
            };
            let otp = ld.otp.as_mut().ok_or(HotpStepError::NotHotp)?;
            let counter = hotp_step(otp)?;
            self.touch(&mut ov);
            let edit = ItemEdit::update(base, &ov, &det)?;
            let report = self.commit(vault_id, vec![edit], vec![]).await?;
            let raced = report.notes.iter().any(|n| match n {
                CommitNote::Merged { item_id: i }
                | CommitNote::ConflictCopy { item_id: i, .. }
                | CommitNote::KeptTrashed { item_id: i }
                | CommitNote::RotationAborted { item_id: i } => *i == item_id,
                CommitNote::Recreated { old_id, .. } => *old_id == item_id,
            });
            reports.push(report);
            if raced {
                continue;
            }
            let (_, det) = self.item(&vault_id, &item_id)?;
            let DetailsBody::Login(ld) = &det.body else {
                return Err(HotpStepError::NotHotp.into());
            };
            let otp = ld.otp.as_ref().ok_or(HotpStepError::NotHotp)?;
            if otp.counter != counter.checked_add(1) {
                continue;
            }
            let code = hotp_code(otp, counter).ok_or(HotpStepError::NotHotp)?;
            return Ok(HotpNext {
                code,
                counter,
                reports,
            });
        }
        Err(Error::ConflictRetriesExhausted)
    }

    /// A login's passkeys (api §22 `PasskeyList`): metadata only, no key material.
    pub fn passkey_list(&self, vault_id: &VaultId, item_id: &ItemId) -> Result<Vec<PasskeyInfo>> {
        let (ov, det) = self.item(vault_id, item_id)?;
        match (&ov.body, &det.body) {
            (OverviewBody::Login(lo), DetailsBody::Login(ld)) => Ok(passkey::passkey_infos(lo, ld)),
            _ => Ok(Vec::new()),
        }
    }

    /// Renames a passkey (api §22 `PasskeyRename`, data-model §21.1): sets its `label` (empty removes
    /// it), never the RP's user name. `Ok(None)` when nothing changed. A sensitive login needs
    /// `reauth`.
    pub async fn passkey_rename(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        credential_id: &[u8],
        label: &str,
        reauth: bool,
    ) -> Result<Option<CommitReport>> {
        self.passkey_edit(vault_id, item_id, reauth, |lo, _| {
            passkey::set_label(lo, credential_id, label)
        })
        .await
    }

    /// Deletes a passkey (api §22 `PasskeyDelete`, data-model §21.3): its reference and secret in one
    /// write; not undoable. The caller has asked for confirmation naming site and user and done the
    /// D66 user verification (TM-R65). `passkey_no_credential` if the login has no such passkey. A
    /// sensitive login needs `reauth`.
    pub async fn passkey_delete(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        credential_id: &[u8],
        reauth: bool,
    ) -> Result<CommitReport> {
        self.passkey_edit(vault_id, item_id, reauth, |lo, ld| {
            if passkey::remove(lo, ld, credential_id) {
                Ok(true)
            } else {
                Err(PasskeyError::NoCredential)
            }
        })
        .await?
        .ok_or(Error::Protocol("passkey delete changed nothing"))
    }

    /// Records a successful assertion with this login's passkey (data-model §21.2, AP-D3): writes
    /// `last_used_at` = today's UTC day, at most once per passkey per day. The asserting client calls
    /// it after [`passkey_assert`](Self::passkey_assert) succeeded. `Ok(None)` when no write was
    /// due.
    pub async fn passkey_record_use(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        credential_id: &[u8],
    ) -> Result<Option<CommitReport>> {
        let now = self.config.now();
        self.passkey_edit(vault_id, item_id, true, |_, ld| {
            Ok(passkey::mark_used(ld, credential_id, now))
        })
        .await
    }

    async fn passkey_edit(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        reauth: bool,
        f: impl FnOnce(
            &mut crate::model::LoginOverview,
            &mut crate::model::LoginDetails,
        ) -> core::result::Result<bool, PasskeyError>,
    ) -> Result<Option<CommitReport>> {
        let base = self.edit_base(&vault_id, &item_id)?;
        let (mut ov, mut det) = base.parts()?;
        if ov.common.details_need_reauth() && !reauth {
            return Err(PasskeyError::ReauthRequired.into());
        }
        let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&mut ov.body, &mut det.body)
        else {
            return Err(PasskeyError::NotALogin.into());
        };
        if !f(lo, ld)? {
            return Ok(None);
        }
        self.touch(&mut ov);
        let edit = ItemEdit::update(base, &ov, &det)?;
        Ok(Some(self.commit(vault_id, vec![edit], vec![]).await?))
    }

    /// The `otpauth-migration://` import plan (api §22 `MigrationPreview`, data-model §21.4) for the
    /// scanned payloads against this vault's logins (not trashed).
    pub fn migration_plan(
        &self,
        vault_id: &VaultId,
        payloads: &[SecretString],
    ) -> Result<MigrationPlan> {
        let mut logins = Vec::new();
        for (id, ov) in self.overviews(vault_id)? {
            let OverviewBody::Login(lo) = &ov.body else {
                continue;
            };
            if ov.common.is_trashed() {
                continue;
            }
            // Only a login with an `otp` is opened: its seed is compared, never shown.
            let otp = match lo.otp_kind {
                Some(_) => match self.item(vault_id, &id)?.1.body {
                    DetailsBody::Login(ld) => ld.otp,
                    _ => None,
                },
                None => None,
            };
            let has = lo.otp_kind.is_some();
            logins.push((id, ov.common.title.clone(), lo.urls.clone(), otp, has));
        }
        let views: Vec<OtpVaultLogin<'_>> = logins
            .iter()
            .map(|(id, title, urls, otp, _)| OtpVaultLogin {
                id: *id,
                title,
                urls,
                otp: otp.as_ref(),
            })
            .collect();
        let mut plan = build_migration_plan(payloads, &views);
        // A login whose `otp` this reader couldn't open still counts as having one (never overwrite).
        for r in &mut plan.rows {
            if let Some(item) = r.add_to()
                && logins
                    .iter()
                    .any(|(id, _, _, otp, has)| *id == item && *has && otp.is_none())
            {
                r.target = crate::import::migration::MigrationTarget::Conflict {
                    item,
                    choice: Default::default(),
                    title: r
                        .issuer
                        .clone()
                        .or_else(|| r.account.clone())
                        .unwrap_or_else(|| crate::import::migration::MIGRATION_UNTITLED.to_owned()),
                };
            }
        }
        Ok(plan)
    }

    /// Writes a migration plan (api §22 `MigrationApply`): new logins, and the `otp` of matched logins
    /// that still have none (never overwritten). At most 200 puts per commit.
    pub async fn commit_migration(
        &mut self,
        vault_id: VaultId,
        plan: &MigrationPlan,
    ) -> Result<MigrationApplied> {
        let now = self.config.now();
        let mut applied = MigrationApplied::default();
        let mut edits = Vec::new();
        let mut kinds = Vec::new();
        for (i, row) in plan.rows.iter().enumerate() {
            if let Some((mut ov, det)) = row.to_new_item(now) {
                ov.common.updated_by = Some(self.device.device_id);
                let edit = ItemEdit::new_item(vault_id, &ov, &det)?;
                kinds.push((edit.item_id, true));
                edits.push(edit);
                continue;
            }
            let Some(item) = row.add_to() else {
                applied.skipped.push(i);
                continue;
            };
            let base = match self.edit_base(&vault_id, &item) {
                Ok(b) => b,
                Err(Error::UnknownItem | Error::ReadOnlyItem) => {
                    applied.skipped.push(i);
                    continue;
                }
                Err(e) => return Err(e),
            };
            let (mut ov, mut det) = base.parts()?;
            let written = match (&mut ov.body, &mut det.body) {
                (OverviewBody::Login(lo), DetailsBody::Login(ld)) => row.apply_to_existing(lo, ld),
                _ => false,
            };
            if !written {
                applied.skipped.push(i);
                continue;
            }
            self.touch(&mut ov);
            kinds.push((item, false));
            edits.push(ItemEdit::update(base, &ov, &det)?);
        }
        while !edits.is_empty() {
            let rest = edits.split_off(edits.len().min(super::MAX_PUTS_PER_COMMIT));
            let chunk = core::mem::replace(&mut edits, rest);
            applied
                .reports
                .push(self.commit(vault_id, chunk, vec![]).await?);
        }
        for (id, new) in kinds {
            if new {
                applied.created.push(id);
            } else {
                applied.updated.push(id);
            }
        }
        Ok(applied)
    }

    fn touch(&self, ov: &mut Overview) {
        ov.common.updated_at = self.config.now();
        ov.common.updated_by = Some(self.device.device_id);
    }
}
