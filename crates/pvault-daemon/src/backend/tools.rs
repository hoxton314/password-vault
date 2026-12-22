//! The generator (core `generator`) and the CSV import (rotation-agent §1, core `import`).

use pvault_core::client::Transport;
use pvault_core::encoding::VaultId;
use pvault_core::generator::{
    PassphraseOptions, PasswordRules, ResolvedPolicy, Separator, generate_passphrase,
    generate_password, resolve_policy,
};
use std::collections::HashMap;

use pvault_core::encoding::ItemId;
use pvault_core::import::{
    ConflictResolution, FlagKind, ImportFormat as CoreFormat, ImportPlan, NotImportedReason,
    PlanEntry, PlannedLogin, TextEncoding, VaultLogin, build_plan, parse_csv,
};
use pvault_core::model::{Details, DetailsBody, OverviewBody, UrlEntry};
use pvault_core::rng::OsRng;
use pvault_core::secret::SecretBytes;
use pvault_native::ipc::{
    GeneratorOptions, ImportChoice, ImportEntryView, ImportFormat, ImportPlanView,
    ImportResolution, ImportSkippedRowView, IpcError, Reply, SecretField,
};

use super::errors::{bad, ce, internal};
use super::vault::{DaemonClient, Vault};

/// Largest export file read (a few thousand logins are well under this).
const MAX_IMPORT_BYTES: u64 = 16 * 1024 * 1024;

/// A password or passphrase.
pub(crate) fn generate(o: &GeneratorOptions) -> Result<Reply, IpcError> {
    let g = if o.passphrase {
        let words = o
            .length
            .map_or(PassphraseOptions::default().words, |n| n as usize);
        generate_passphrase(
            &mut OsRng,
            &PassphraseOptions {
                words,
                separator: Separator::Hyphen,
            },
        )
        .map_err(|e| bad(e.code()))?
    } else {
        let policy = if o.length.is_none() && o.digits.is_none() && o.symbols.is_none() {
            ResolvedPolicy::default_policy()
        } else {
            let len = o
                .length
                .map_or(ResolvedPolicy::default_policy().length(), |n| n as usize);
            let mut text =
                format!("required: lower; required: upper; minlength: {len}; maxlength: {len};");
            if o.digits != Some(false) {
                text.push_str(" required: digit;");
            }
            if o.symbols != Some(false) {
                text.push_str(" required: [-_.!@#$%^&*+=?];");
            }
            let rules = PasswordRules::parse(&text).map_err(|e| bad(e.code()))?;
            resolve_policy(Some(&rules), None, None).map_err(|e| bad(e.code()))?
        };
        generate_password(&mut OsRng, &policy).map_err(|e| bad(e.code()))?
    };
    Ok(Reply::Generated {
        value: SecretField::from_secret_string(&g.secret),
        // Set from the lock policy by the daemon.
        clear_after_seconds: 0,
    })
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

fn format_view(f: CoreFormat) -> ImportFormat {
    match f {
        CoreFormat::Edge => ImportFormat::EdgeCsv,
        CoreFormat::Apple => ImportFormat::AppleCsv,
        CoreFormat::Bitwarden => ImportFormat::BitwardenCsv,
        CoreFormat::OnePassword => ImportFormat::OnePasswordCsv,
        CoreFormat::KeePassXc => ImportFormat::KeePassXcCsv,
        CoreFormat::KeePass2 => ImportFormat::KeePass2Csv,
        CoreFormat::Firefox => ImportFormat::FirefoxCsv,
    }
}

fn resolution_view(r: ConflictResolution) -> ImportResolution {
    match r {
        ConflictResolution::KeepVault => ImportResolution::KeepVault,
        ConflictResolution::Replace => ImportResolution::Replace,
        ConflictResolution::KeepBoth => ImportResolution::KeepBoth,
    }
}

fn entry_view(index: usize, e: &PlanEntry, titles: &HashMap<ItemId, String>) -> ImportEntryView {
    let p: &PlannedLogin = e.incoming();
    let (action, resolution, add_urls) = match e {
        PlanEntry::New(_) => ("create", None, false),
        PlanEntry::Duplicate { .. } => ("duplicate", None, false),
        PlanEntry::Conflict {
            resolution,
            add_urls,
            ..
        } => ("conflict", Some(resolution_view(*resolution)), *add_urls),
    };
    let vault_item = e.vault_item();
    ImportEntryView {
        index: u32::try_from(index).unwrap_or(u32::MAX),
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
        vault_item: vault_item.map(|i| i.to_b64url()),
        vault_item_title: vault_item.and_then(|i| titles.get(&i).cloned()),
        password_present: !p.password.is_empty(),
        has_otp: p.totp_seed_exposed(),
        has_notes: p.notes.is_some(),
        resolution,
        add_urls,
        export_conflict_group: p.export_conflict_group,
        reuse_group: p.reuse_group,
        has_fields: !p.fields.is_empty(),
        archived: p.archived,
    }
}

/// The preview of a plan (no secrets).
fn plan_view<T: Transport>(
    c: &DaemonClient<T>,
    vault_id: &VaultId,
    plan_id: u64,
    plan: &ImportPlan,
) -> Result<ImportPlanView, IpcError> {
    let titles: HashMap<ItemId, String> = c
        .overviews(vault_id)
        .map_err(ce)?
        .into_iter()
        .map(|(id, o)| (id, o.common.title))
        .collect();
    Ok(ImportPlanView {
        plan_id,
        entries: plan
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| entry_view(i, e, &titles))
            .collect(),
        rows: u32::try_from(plan.rows).unwrap_or(u32::MAX),
        not_imported: plan
            .not_imported
            .iter()
            .map(|n| ImportSkippedRowView {
                row: n.row,
                reason: reason_text(n.reason),
                had_otp: n.had_otp,
                had_notes: n.had_notes,
                had_fields: n.had_fields,
            })
            .collect(),
        extra_columns: plan.extra_columns.clone(),
        format: format_view(plan.format),
    })
}

/// Reads and plans an import into vault `vault` (nothing is written yet).
pub(crate) async fn import_plan<T: Transport>(
    vault: &Vault<T>,
    format: ImportFormat,
    path: &str,
    target: &str,
) -> Result<ImportPlanView, IpcError> {
    if format == ImportFormat::Unknown {
        return Err(bad("unknown import format"));
    }
    let vault_id = VaultId::from_b64url(target).map_err(|_| bad("bad vault id"))?;
    let path = std::path::Path::new(path);
    if !path.is_absolute() {
        return Err(bad("the import path must be absolute"));
    }
    let len = std::fs::metadata(path)
        .map_err(|e| bad(format!("{}: {e}", path.display())))?
        .len();
    if len > MAX_IMPORT_BYTES {
        return Err(bad("the export file is too large"));
    }
    let bytes = SecretBytes::from_vec(
        std::fs::read(path).map_err(|e| bad(format!("{}: {e}", path.display())))?,
    );
    let parsed = parse_csv(bytes, TextEncoding::Utf8).map_err(|e| bad(format!("import: {e}")))?;
    if format != ImportFormat::Auto && format != format_view(parsed.format()) {
        return Err(bad(format!(
            "the file is not in the chosen format: it is a {} export",
            parsed.format().name()
        )));
    }
    let plan = {
        let c = vault.client().await;
        let ovs = c.overviews(&vault_id).map_err(ce)?;
        let dets: Vec<Details> = ovs
            .iter()
            .map(|(id, _)| c.item(&vault_id, id).map(|x| x.1))
            .collect::<Result<_, _>>()
            .map_err(ce)?;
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
        build_plan(parsed, &logins, &mut OsRng).map_err(|_| internal("rng"))?
    };
    let plan_id = vault
        .next_plan
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let view = plan_view(&*vault.client().await, &vault_id, plan_id, &plan)?;
    vault
        .imports
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(plan_id, (vault_id, plan));
    Ok(view)
}

/// Sets per-entry choices of a stored plan (rotation-agent §1.5) and returns the updated preview.
pub(crate) async fn import_resolve<T: Transport>(
    vault: &Vault<T>,
    plan_id: u64,
    choices: &[ImportChoice],
) -> Result<ImportPlanView, IpcError> {
    let vault_id = {
        let mut plans = vault.imports.lock().unwrap_or_else(|e| e.into_inner());
        let (vault_id, plan) = plans
            .get_mut(&plan_id)
            .ok_or_else(|| bad("no such import plan"))?;
        // Check every choice first: on an error the plan stays as it was.
        let mut set = Vec::new();
        for ch in choices {
            let i = usize::try_from(ch.index).unwrap_or(usize::MAX);
            match plan.entries.get(i) {
                Some(PlanEntry::Conflict { .. }) => {}
                Some(_) => return Err(bad(format!("entry {} is not a conflict", ch.index))),
                None => return Err(bad(format!("no entry {}", ch.index))),
            }
            let r = match ch.resolution {
                ImportResolution::KeepVault => ConflictResolution::KeepVault,
                ImportResolution::Replace => ConflictResolution::Replace,
                ImportResolution::KeepBoth => ConflictResolution::KeepBoth,
                ImportResolution::Unknown => return Err(bad("unknown resolution")),
            };
            // Only "keep vault" adds the row's URLs by choice; "replace" always does, "keep both" never.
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
        *vault_id
    };
    let c = vault.client().await;
    let plans = vault.imports.lock().unwrap_or_else(|e| e.into_inner());
    let (_, plan) = plans
        .get(&plan_id)
        .ok_or_else(|| bad("no such import plan"))?;
    plan_view(&c, &vault_id, plan_id, plan)
}

/// Applies a plan, leaving out the entries in `skip`.
pub(crate) async fn import_apply<T: Transport>(
    vault: &Vault<T>,
    plan_id: u64,
    skip: &[u32],
) -> Result<Reply, IpcError> {
    let (vault_id, mut plan) = vault
        .imports
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&plan_id)
        .ok_or_else(|| bad("no such import plan"))?;
    let not_imported = plan.not_imported.len();
    let mut skipped = 0u32;
    let mut i = 0u32;
    plan.entries.retain(|_| {
        let keep = !skip.contains(&i);
        i += 1;
        if !keep {
            skipped += 1;
        }
        keep
    });
    // Conflicts keep the vault's password unless the user chose otherwise (`ImportResolve`).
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
    let mut c = vault.client().await;
    if let Err(e) = c.commit_import(vault_id, &plan).await {
        return Err(vault.note_error(&c, &e).await);
    }
    vault.save(&c)?;
    vault.changed(&c);
    Ok(Reply::ImportApplied {
        created: u32::try_from(created).unwrap_or(u32::MAX),
        updated: u32::try_from(updated).unwrap_or(u32::MAX),
        skipped: skipped + u32::try_from(not_imported).unwrap_or(u32::MAX),
    })
}
