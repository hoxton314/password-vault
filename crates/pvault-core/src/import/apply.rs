//! Turning a plan entry into item parts (rotation-agent.md §1.5, §2.7; data-model.md §2.4, §3.2).

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::plan::{
    ConflictResolution, EXTRA_OTP_LABEL, NOTES_SEPARATOR, PlanEntry, PlannedLogin, entry_site,
};
use crate::encoding::ItemId;
use crate::model::{
    CommonDetails, CommonOverview, CustomField, CustomFieldId, Details, DetailsBody, Extra,
    FieldKind, HistoryEntry, HistoryReason, HistoryVia, ImportSource, LoginDetails, LoginOverview,
    MAX_HISTORY, MAX_TAGS, Ms, Otp, OtpAlg, OtpKind, Overview, OverviewBody, RotationOverview,
    RotationReason, RotationState, RotationSubtasks, casefold_tag,
};
use crate::otp::{OtpAlgorithm, OtpConfig};
use crate::rng::{RngError, SecureRng};
use crate::secret::{SecretBytes, SecretString};

/// Why a plan entry could not be applied to a vault item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ApplyError {
    /// The given parts are not a login's.
    #[error("vault item is not a login")]
    NotALogin,
    /// The entry is [`PlanEntry::New`]: it creates an item, it doesn't change one.
    #[error("plan entry does not change a vault item")]
    NotAVaultChange,
    /// The RNG failed (custom field ids).
    #[error(transparent)]
    Rng(#[from] RngError),
}

impl ApplyError {
    /// Stable snake_case code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotALogin => "not_a_login",
            Self::NotAVaultChange => "not_a_vault_change",
            Self::Rng(e) => e.code(),
        }
    }
}

/// The model's `Otp` for a parsed OTP configuration (data-model.md §2.4).
fn model_otp(cfg: &OtpConfig) -> Otp {
    let (kind, period, counter) = match cfg.kind {
        crate::otp::OtpKind::Totp { period } => {
            (OtpKind::Totp, Some(u64::from(period.get())), None)
        }
        crate::otp::OtpKind::Hotp { counter } => (OtpKind::Hotp, None, Some(counter)),
    };
    Otp {
        kind,
        secret: SecretBytes::from_slice(cfg.secret.expose_secret()),
        alg: match cfg.algorithm {
            OtpAlgorithm::Sha1 => OtpAlg::Sha1,
            OtpAlgorithm::Sha256 => OtpAlg::Sha256,
            OtpAlgorithm::Sha512 => OtpAlg::Sha512,
        },
        digits: u64::from(cfg.digits.get()),
        period,
        counter,
        issuer: cfg.issuer.clone(),
        label: cfg.label.clone(),
        extra: Extra::default(),
    }
}

/// Whether a stored OTP generates the same codes as a parsed one (secret compared in constant time;
/// issuer and label ignored).
fn same_otp(stored: &Otp, cfg: &OtpConfig) -> bool {
    let m = model_otp(cfg);
    let same_secret = bool::from(stored.secret.ct_eq(&m.secret));
    same_secret
        && stored.kind == m.kind
        && stored.alg == m.alg
        && stored.digits == m.digits
        && stored.period_or_default() == m.period_or_default()
}

fn hidden_field<R: SecureRng + ?Sized>(
    label: &str,
    value: &SecretString,
    rng: &mut R,
) -> Result<CustomField, RngError> {
    Ok(CustomField {
        id: CustomFieldId::random(rng)?,
        label: label.to_owned(),
        kind: FieldKind::Hidden,
        value: value.clone_secret(),
        extra: Extra::default(),
    })
}

fn imported_history(password: &SecretString, now: Ms) -> HistoryEntry {
    HistoryEntry {
        password: password.clone_secret(),
        retired_at: now,
        reason: HistoryReason::ImportedConflict,
        via: Some(HistoryVia::Import),
        extra: Extra::default(),
    }
}

/// Puts a password of the file into the history, unless the item has it already.
fn keep_in_history(det: &mut LoginDetails, password: &SecretString, now: Ms) -> bool {
    let known = det
        .password
        .iter()
        .chain(det.history.iter().map(|h| &h.password))
        .any(|p| bool::from(p.ct_eq(password)));
    if !known {
        det.history.insert(0, imported_history(password, now));
        det.history.truncate(MAX_HISTORY);
    }
    !known
}

fn subtasks(p: &PlannedLogin) -> Option<RotationSubtasks> {
    (p.totp_seed_exposed() || p.notes_review()).then(|| RotationSubtasks {
        totp_seed_exposed: p.totp_seed_exposed(),
        notes_review: p.notes_review(),
        extra: Extra::default(),
    })
}

impl PlannedLogin {
    /// The overview and details of the new login this planned login becomes (§1.5):
    ///
    /// - title, `host`-mode URLs, username, password, notes, OTP and tags as planned; hidden custom
    ///   fields for unparsed or extra OTP values and the export's own custom fields (ids drawn from
    ///   `rng`, in order); older passwords of the same login in the history;
    /// - archived (`archived_at` = `imported_at`) when it was in the source;
    /// - `rotation`: queued, reason `imported`, state `pending` (D12: every imported item, no
    ///   exception), with the §2.7 sub-tasks `totp_seed_exposed` / `notes_review` when an OTP or
    ///   notes were in the file;
    /// - `source: {kind, imported_at}` (no file name);
    /// - `password_updated_at` absent: the password's age is unknown, not "now".
    ///
    /// `created_at` / `updated_at` = `imported_at`. The caller assigns the item id and encrypts.
    pub fn to_new_item<R: SecureRng + ?Sized>(
        &self,
        imported_at: Ms,
        rng: &mut R,
    ) -> Result<(Overview, Details), RngError> {
        let mut rotation = RotationOverview::queued(vec![RotationReason::Imported]);
        rotation.subtasks = subtasks(self);
        let login_ov = LoginOverview {
            urls: self.urls.clone(),
            username: self.username.clone(),
            has_password: true,
            password_updated_at: None,
            otp_kind: self.otp.as_ref().map(|o| model_otp(o).kind),
            rotation: Some(rotation),
            source: Some(ImportSource {
                kind: self.format.source_kind(),
                imported_at,
                extra: Extra::default(),
            }),
            ..LoginOverview::default()
        };
        let custom_fields = self
            .hidden_otps
            .iter()
            .map(|h| (h.label, &h.value))
            .chain(self.fields.iter().map(|f| (f.label.as_str(), &f.value)))
            .map(|(label, value)| hidden_field(label, value, rng))
            .collect::<Result<Vec<_>, _>>()?;
        let common_det = CommonDetails {
            notes: self.notes.as_ref().map(SecretString::clone_secret),
            custom_fields,
            attachments: Vec::new(),
        };
        let login_det = LoginDetails {
            password: Some(self.password.clone_secret()),
            otp: self.otp.as_ref().map(model_otp),
            history: self
                .older_passwords
                .iter()
                .map(|p| imported_history(p, imported_at))
                .collect(),
            ..LoginDetails::default()
        };
        let mut common_ov = CommonOverview::new(self.title.clone(), imported_at);
        common_ov.tags = self.tags.clone();
        common_ov.archived_at = self.archived.then_some(imported_at);
        Ok((
            Overview::new(common_ov, OverviewBody::Login(login_ov)),
            Details::new(common_det, DetailsBody::Login(login_det)),
        ))
    }
}

/// Queues an existing item for rotation with reason `imported` (§1.5: duplicates and conflicts still
/// set `needs_rotation`). A `rotated` item is re-flagged to `pending` (§2.3); an item in any other
/// state keeps it (in progress, snoozed, broken site, closed account). Sub-tasks are OR-ed in.
fn queue(ov: &mut LoginOverview, sub: Option<RotationSubtasks>) -> bool {
    let Some(r) = ov.rotation.as_mut() else {
        let mut r = RotationOverview::queued(vec![RotationReason::Imported]);
        r.subtasks = sub;
        ov.rotation = Some(r);
        return true;
    };
    let mut changed = false;
    if !r.needs_rotation {
        r.needs_rotation = true;
        changed = true;
    }
    if !r.reasons.contains(&RotationReason::Imported) {
        r.reasons.push(RotationReason::Imported);
        changed = true;
    }
    if r.state == RotationState::Rotated {
        r.state = RotationState::Pending;
        changed = true;
    }
    if let Some(sub) = sub {
        let t = r.subtasks.get_or_insert_with(RotationSubtasks::default);
        if sub.totp_seed_exposed && !t.totp_seed_exposed {
            t.totp_seed_exposed = true;
            changed = true;
        }
        if sub.notes_review && !t.notes_review {
            t.notes_review = true;
            changed = true;
        }
    }
    changed
}

/// Adds the incoming URL entries whose site the item doesn't have yet.
fn add_urls(ov: &mut LoginOverview, p: &PlannedLogin) -> bool {
    let mut changed = false;
    for u in &p.urls {
        let Some(site) = entry_site(u) else { continue };
        if !ov
            .urls
            .iter()
            .any(|e| entry_site(e).as_ref() == Some(&site))
        {
            ov.urls.push(u.clone());
            changed = true;
        }
    }
    changed
}

/// Appends the incoming notes unless the item's notes already contain them (idempotent on re-runs).
fn add_notes(common: &mut CommonDetails, p: &PlannedLogin) -> bool {
    let Some(incoming) = &p.notes else {
        return false;
    };
    match &common.notes {
        None => {
            common.notes = Some(incoming.clone_secret());
            true
        }
        Some(existing) if existing.expose_secret().contains(incoming.expose_secret()) => false,
        Some(existing) => {
            let (a, b) = (existing.expose_secret(), incoming.expose_secret());
            let mut joined = Zeroizing::new(String::with_capacity(
                a.len() + NOTES_SEPARATOR.len() + b.len(),
            ));
            joined.push_str(a);
            joined.push_str(NOTES_SEPARATOR);
            joined.push_str(b);
            common.notes = Some(SecretString::from_str_copy(&joined));
            true
        }
    }
}

/// Sets the OTP if the item has none; keeps a different one as a hidden field; adds the hidden OTP
/// fields the item doesn't have yet.
fn add_otps<R: SecureRng + ?Sized>(
    ov: &mut LoginOverview,
    det: &mut LoginDetails,
    common: &mut CommonDetails,
    p: &PlannedLogin,
    rng: &mut R,
) -> Result<bool, RngError> {
    let mut changed = false;
    let mut hidden: Vec<(&str, &SecretString)> = Vec::new();
    if let (Some(cfg), Some(uri)) = (&p.otp, &p.otp_uri) {
        match &det.otp {
            None => {
                let otp = model_otp(cfg);
                ov.otp_kind = Some(otp.kind.clone());
                det.otp = Some(otp);
                changed = true;
            }
            Some(stored) if same_otp(stored, cfg) => {}
            Some(_) => hidden.push((EXTRA_OTP_LABEL, uri)),
        }
    }
    hidden.extend(p.hidden_otps.iter().map(|h| (h.label, &h.value)));
    for (label, value) in hidden {
        let present = common
            .custom_fields
            .iter()
            .any(|f| bool::from(f.value.ct_eq(value)));
        if !present {
            common.custom_fields.push(hidden_field(label, value, rng)?);
            changed = true;
        }
    }
    Ok(changed)
}

/// Adds the export's custom fields the item doesn't have yet (by name and value), as hidden ones.
fn add_fields<R: SecureRng + ?Sized>(
    common: &mut CommonDetails,
    p: &PlannedLogin,
    rng: &mut R,
) -> Result<bool, RngError> {
    let mut changed = false;
    for f in &p.fields {
        let present = common
            .custom_fields
            .iter()
            .any(|c| c.label == f.label && bool::from(c.value.ct_eq(&f.value)));
        if !present {
            common
                .custom_fields
                .push(hidden_field(&f.label, &f.value, rng)?);
            changed = true;
        }
    }
    Ok(changed)
}

/// Adds the file's tags the item doesn't have yet, up to the model's 32.
fn add_tags(tags: &mut Vec<String>, p: &PlannedLogin) -> bool {
    let before = tags.len();
    for t in &p.tags {
        if tags.len() < MAX_TAGS && !tags.iter().any(|x| casefold_tag(x) == casefold_tag(t)) {
            tags.push(t.clone());
        }
    }
    tags.len() > before
}

impl PlanEntry {
    /// What the file had for this entry.
    pub fn incoming(&self) -> &PlannedLogin {
        match self {
            Self::New(p) => p,
            Self::Duplicate { incoming, .. } | Self::Conflict { incoming, .. } => incoming,
        }
    }

    /// The vault item this entry changes, if any.
    pub fn vault_item(&self) -> Option<ItemId> {
        match self {
            Self::New(_) => None,
            Self::Duplicate { vault_item, .. } | Self::Conflict { vault_item, .. } => {
                Some(*vault_item)
            }
        }
    }

    /// The login to create, if this entry creates one: a [`PlanEntry::New`], or a conflict resolved
    /// as [`ConflictResolution::KeepBoth`]. Build it with [`PlannedLogin::to_new_item`].
    pub fn new_item(&self) -> Option<&PlannedLogin> {
        match self {
            Self::New(p) => Some(p),
            Self::Conflict {
                incoming,
                resolution: ConflictResolution::KeepBoth,
                ..
            } => Some(incoming),
            _ => None,
        }
    }

    /// Applies a duplicate or conflict to the decrypted parts of [`vault_item`](Self::vault_item).
    /// Returns whether anything changed (nothing does when the same plan is applied again, so a
    /// resumed import, api.md §5.6, commits only what is missing).
    ///
    /// Every case queues the item for rotation with reason `imported` (D12: the file's password for
    /// this account leaked, whichever value the vault keeps). Then:
    ///
    /// - **Duplicate**: adds the file's URLs for sites the item lacks, its notes (unless already
    ///   there), its OTP (if the item has none; a different one is kept as a hidden field), and the
    ///   custom fields and tags the item lacks. An archived row doesn't archive the vault item.
    /// - **Conflict, keep vault** (default): the imported password goes to `history` (reason
    ///   `imported_conflict`, via `import`), unless already there; then all but the URLs as above. The
    ///   file's URLs are added only when the entry's `add_urls` is set (an explicit choice in the
    ///   preview): they came with a different password.
    /// - **Conflict, replace**: the vault password goes to `history` (`imported_conflict`, `import`)
    ///   and the imported one becomes the password; then everything as for a duplicate.
    /// - **Conflict, keep both**: only the queueing; the row becomes its own item ([`new_item`]).
    ///
    /// But for "keep both", older passwords the file had for this login go to `history` too.
    ///
    /// `updated_at` is set to `now` when something changed. `rng` draws custom field ids.
    ///
    /// [`new_item`]: Self::new_item
    pub fn apply_to_existing<R: SecureRng + ?Sized>(
        &self,
        ov: &mut Overview,
        det: &mut Details,
        now: Ms,
        rng: &mut R,
    ) -> Result<bool, ApplyError> {
        let (incoming, resolution, conflict_add_urls) = match self {
            Self::New(_) => return Err(ApplyError::NotAVaultChange),
            Self::Duplicate { incoming, .. } => (incoming, None, false),
            Self::Conflict {
                incoming,
                resolution,
                add_urls,
                ..
            } => (incoming, Some(*resolution), *add_urls),
        };
        let (OverviewBody::Login(lov), DetailsBody::Login(ldet)) = (&mut ov.body, &mut det.body)
        else {
            return Err(ApplyError::NotALogin);
        };
        let mut changed = queue(lov, subtasks(incoming));
        if resolution != Some(ConflictResolution::KeepBoth) {
            // The file's older passwords of this login, the newest of them on top.
            for p in incoming.older_passwords.iter().rev() {
                changed |= keep_in_history(ldet, p, now);
            }
        }
        match resolution {
            Some(ConflictResolution::KeepBoth) => {
                // The vault item is queued but otherwise left alone.
                if changed {
                    ov.common.updated_at = now;
                }
                return Ok(changed);
            }
            Some(ConflictResolution::Replace) => {
                changed |= ldet.set_password(
                    lov,
                    Some(incoming.password.clone_secret()),
                    now,
                    HistoryReason::ImportedConflict,
                    Some(HistoryVia::Import),
                );
            }
            Some(ConflictResolution::KeepVault) => {
                changed |= keep_in_history(ldet, &incoming.password, now);
            }
            None => {}
        }
        // Keep vault: the file's URLs came with another password; added only on request.
        let urls = match resolution {
            Some(ConflictResolution::KeepVault) => conflict_add_urls,
            _ => true,
        };
        if urls {
            changed |= add_urls(lov, incoming);
        }
        changed |= add_notes(&mut det.common, incoming);
        changed |= add_otps(lov, ldet, &mut det.common, incoming, rng)?;
        changed |= add_fields(&mut det.common, incoming, rng)?;
        changed |= add_tags(&mut ov.common.tags, incoming);
        if changed {
            ov.common.updated_at = now;
        }
        Ok(changed)
    }
}
