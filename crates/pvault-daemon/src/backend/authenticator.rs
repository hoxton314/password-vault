//! Phase AP (api.md §22, D111; data-model §21, threat-model §21): the all-codes list, the HOTP
//! step, adding a code from an `otpauth://` URI, the `otpauth-migration://` import, and an item's
//! passkeys (list, rename, delete). Every rule is the core client's
//! (`pvault_core::client::authenticator`); this module maps the IPC, asks the prompts and keeps the
//! migration plans.
//!
//! - **Codes, never seeds** (AP-D1, TM-R61): replies carry current codes and metadata only.
//! - **HOTP** (audit C6): the counter is committed before the code is returned; a failed write
//!   returns no code.
//! - **QR decoding is the desktop app's** (TM-R63, audit C1): `OtpAdd` and `MigrationPreview` get
//!   the decoded URIs, never an image.
//! - **D24**: a sensitive login's HOTP step, `OtpAdd`, rename and delete ask for the re-auth first
//!   ([`Vault::gate`]); the list shows it without a code.
//! - **Passkey delete** (AP-D2, TM-R65): after the UI's confirmation, the daemon asks for the D66
//!   user verification as for a passkey create ([`DaemonBackend::verify`]: the quick-unlock PIN or
//!   the master password; the master password for a sensitive login) before the write.

use pvault_core::client::{Error as ClientError, ItemEdit, MigrationApplied};
use pvault_core::encoding::{ItemId, VaultId, decode_b64url, encode_b64url};
use pvault_core::import::migration::{MigrationChoice, MigrationPlan, MigrationTarget};
use pvault_core::model::{
    CommonDetails, CommonOverview, Details, DetailsBody, LoginDetails, LoginOverview, OtpKind,
    Overview, OverviewBody,
};
use pvault_core::otp::parse_otpauth_uri;
use pvault_core::passkey::PasskeyInfo;
use pvault_core::secret::SecretString;
use pvault_native::ipc::{
    ErrorCode, IpcError, MigrationChoiceView, MigrationMissingView, MigrationPayloadErrorView,
    MigrationPlanView, MigrationRefusedView, MigrationRowChoice, MigrationRowView,
    MigrationTargetView, OtpKindView, OtpListEntryView, PasskeyView, Reply, Request, SecretField,
};

use super::errors::{bad, ce, internal};
use super::vault::{DaemonClient, Vault, locate, now_ms, parse_item, refuse_record_lookalike};
use super::{DaemonBackend, DaemonTransport};
use crate::daemon::Prompter;

/// Core codes these requests fail with that name the request's own problem (not a server or
/// chain failure): answered with the code as the message.
const CODES: &[(&str, ErrorCode)] = &[
    ("not_hotp", ErrorCode::BadRequest),
    ("hotp_counter_exhausted", ErrorCode::BadRequest),
    ("reauth_required", ErrorCode::Unauthorized),
    ("passkey_no_credential", ErrorCode::NotFound),
    ("passkey_label_too_long", ErrorCode::BadRequest),
    ("not_a_login", ErrorCode::BadRequest),
];

fn local(e: &ClientError) -> Option<IpcError> {
    CODES
        .iter()
        .find(|(c, _)| *c == e.code())
        .map(|(c, k)| IpcError::new(*k, *c))
}

fn kind_view(k: &OtpKind) -> OtpKindView {
    match k {
        OtpKind::Totp => OtpKindView::Totp,
        OtpKind::Hotp => OtpKindView::Hotp,
        OtpKind::Unknown(_) => OtpKindView::Unknown,
    }
}

fn parse_vault(s: &str) -> Result<VaultId, IpcError> {
    VaultId::from_b64url(s).map_err(|_| bad("bad vault id"))
}

fn parse_credential(s: &str) -> Result<Vec<u8>, IpcError> {
    decode_b64url(s)
        .ok()
        .filter(|c| !c.is_empty())
        .ok_or_else(|| bad("bad credential id"))
}

fn index(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}

/// The item's revision now (0 if it went).
fn revision<T: DaemonTransport>(c: &DaemonClient<T>, v: &VaultId, id: &ItemId) -> u64 {
    c.vault(v)
        .ok()
        .and_then(|vv| vv.records.get(id).map(|r| r.revision))
        .unwrap_or(0)
}

fn passkey_view(p: PasskeyInfo) -> PasskeyView {
    PasskeyView {
        credential_id_b64: encode_b64url(&p.credential_id),
        rp_id: p.rp_id,
        user_name: p.user_name,
        user_display_name: p.user_display_name,
        label: p.label,
        created_at: p.created_at,
        last_used_at: p.last_used_at,
    }
}

/// The preview of a stored plan.
fn plan_view<T: DaemonTransport>(
    c: &DaemonClient<T>,
    vault_id: &VaultId,
    plan_id: u64,
    plan: &MigrationPlan,
) -> Result<MigrationPlanView, IpcError> {
    let titles: std::collections::HashMap<ItemId, String> = c
        .overviews(vault_id)
        .map_err(ce)?
        .into_iter()
        .map(|(id, ov)| (id, ov.common.title))
        .collect();
    let existing = |item: &ItemId| {
        (
            Some(item.to_b64url()),
            titles.get(item).map(|t| pvault_native::ipc::text::clean(t)),
        )
    };
    let rows = plan
        .rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let target = match &r.target {
                MigrationTarget::NewLogin { title } => MigrationTargetView {
                    action: "new_login".into(),
                    new_title: Some(title.clone()),
                    ..Default::default()
                },
                MigrationTarget::AddTo { item } => {
                    let (item, item_title) = existing(item);
                    MigrationTargetView {
                        action: "add_to".into(),
                        item,
                        item_title,
                        ..Default::default()
                    }
                }
                MigrationTarget::Conflict {
                    item,
                    choice,
                    title,
                } => {
                    let (item, item_title) = existing(item);
                    MigrationTargetView {
                        action: "conflict".into(),
                        item,
                        item_title,
                        new_title: Some(title.clone()),
                        choice: match choice {
                            MigrationChoice::Skip => MigrationChoiceView::Skip,
                            MigrationChoice::NewLogin => MigrationChoiceView::NewLogin,
                        },
                    }
                }
                MigrationTarget::AlreadyPresent { item } => {
                    let (item, item_title) = existing(item);
                    MigrationTargetView {
                        action: "already_present".into(),
                        item,
                        item_title,
                        ..Default::default()
                    }
                }
            };
            MigrationRowView {
                index: index(i),
                payload: index(r.source.0),
                entry: index(r.source.1),
                issuer: r.issuer.clone(),
                account: r.account.clone(),
                kind: kind_view(&r.kind),
                target,
            }
        })
        .collect();
    Ok(MigrationPlanView {
        plan_id,
        vault: vault_id.to_b64url(),
        rows,
        refused: plan
            .refused
            .iter()
            .map(|r| MigrationRefusedView {
                payload: index(r.source.0),
                entry: index(r.source.1),
                issuer: r.issuer.clone(),
                account: r.account.clone(),
                reason: r.reason.code().into(),
            })
            .collect(),
        missing_parts: plan
            .batches
            .iter()
            .filter(|b| !b.missing().is_empty())
            .map(|b| MigrationMissingView {
                batch_id: b.batch_id,
                batch_size: b.batch_size,
                missing: b.missing(),
            })
            .collect(),
        payload_errors: plan
            .payload_errors
            .iter()
            .map(|(i, e)| MigrationPayloadErrorView {
                payload: index(*i),
                code: e.code().into(),
            })
            .collect(),
        repeated_payloads: plan.repeated_payloads.iter().map(|i| index(*i)).collect(),
    })
}

/// The `MigrationApply` answer (api.md §22). All written: [`Reply::ImportApplied`], conflict copies
/// counted in `created` (each is a new login holding the imported version). A later chunk failed
/// (core `MigrationApplied::failed`, review F8): never reported as success but as an error with the
/// cause's code and `server_code`, its message starting `migration_partial:` with what *was*
/// written, so an older client shows a failure, not "imported".
fn applied_reply(a: &MigrationApplied, cause: Option<IpcError>) -> Result<Reply, IpcError> {
    let (created, updated, copies, skipped) = (
        index(a.created.len()),
        index(a.updated.len()),
        index(a.conflict_copies.len()),
        index(a.skipped.len()),
    );
    match cause {
        None => Ok(Reply::ImportApplied {
            created: created.saturating_add(copies),
            updated,
            skipped,
        }),
        Some(cause) => {
            let mut e = IpcError::new(
                cause.code,
                format!(
                    "migration_partial: created={created} updated={updated} \
                     conflict_copies={copies} skipped={skipped}; the rest was not written: {}",
                    cause.message
                ),
            );
            e.server_code = cause.server_code;
            Err(e)
        }
    }
}

impl<T: DaemonTransport> DaemonBackend<T> {
    /// Serves one Phase AP request (see the module docs).
    pub(crate) async fn authenticator_request(
        &self,
        vault: &Vault<T>,
        request: Request,
        prompts: &Prompter,
    ) -> Result<Reply, IpcError> {
        match request {
            Request::OtpList => {
                let c = vault.client().await;
                let list = c.otp_list(now_ms() / 1000).map_err(ce)?;
                vault.ensure_live()?;
                let entries = list
                    .into_iter()
                    .map(|e| OtpListEntryView {
                        item: e.item_id.to_b64url(),
                        vault: e.vault_id.to_b64url(),
                        title: e.title,
                        issuer: e.issuer,
                        label: e.label,
                        kind: kind_view(&e.kind),
                        digits: e.digits.and_then(|d| u32::try_from(d).ok()),
                        period: e.period.and_then(|p| u32::try_from(p).ok()),
                        sensitive: e.sensitive,
                        code: e.code.as_ref().map(SecretField::from_secret_string),
                        remaining: e.remaining,
                    })
                    .collect();
                Ok(Reply::OtpList {
                    entries,
                    clear_after_seconds: 0, // set from the lock policy by the daemon
                })
            }
            Request::OtpHotpNext { item } => {
                let id = parse_item(&item)?;
                vault.gate(&id, prompts).await?;
                let mut c = vault.client().await;
                let v = locate(&c, &id)?;
                // `reauth`: the gate above asked for it if the login is sensitive.
                let next = match c.otp_hotp_next(v, id, true).await {
                    Ok(n) => n,
                    Err(e) => return Err(self.write_error(vault, &c, &e).await),
                };
                vault.save(&c)?;
                vault.changed(&c);
                vault.ensure_live()?;
                Ok(Reply::Otp {
                    code: SecretField::from_secret_string(&next.code),
                    period_seconds: 0,
                    remaining_seconds: 0,
                    clear_after_seconds: 0, // set from the lock policy by the daemon
                })
            }
            Request::OtpAdd {
                item,
                vault: target,
                uri,
            } => self.otp_add(vault, prompts, item, target, uri).await,
            Request::MigrationPreview {
                vault: target,
                payloads,
            } => {
                let vault_id = parse_vault(&target)?;
                let payloads: Vec<SecretString> = payloads
                    .into_iter()
                    .map(|p| p.into_secret_string().ok_or_else(|| bad("not UTF-8")))
                    .collect::<Result<_, _>>()?;
                let plan_id = vault
                    .next_plan
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let c = vault.client().await;
                let writable = c.vault(&vault_id).map_err(ce)?.role.as_str().to_owned();
                if !matches!(writable.as_str(), "owner" | "write") {
                    return Err(bad("not_writable"));
                }
                let plan = c.migration_plan(&vault_id, &payloads).map_err(ce)?;
                let view = plan_view(&c, &vault_id, plan_id, &plan)?;
                drop(c);
                // Only the latest plan is kept (final review L4): an earlier preview's seeds go
                // now, not at the lock.
                let mut plans = vault.migrations.lock().unwrap_or_else(|e| e.into_inner());
                plans.clear();
                plans.insert(plan_id, (vault_id, plan));
                Ok(Reply::MigrationPlan(view))
            }
            Request::MigrationApply { plan_id, choices } => {
                self.migration_apply(vault, prompts, plan_id, &choices)
                    .await
            }
            Request::PasskeyList { item } => {
                let id = parse_item(&item)?;
                let c = vault.client().await;
                let v = locate(&c, &id)?;
                let list = c.passkey_list(&v, &id).map_err(ce)?;
                vault.ensure_live()?;
                Ok(Reply::Passkeys(
                    list.into_iter().map(passkey_view).collect(),
                ))
            }
            Request::PasskeyRename {
                item,
                credential_id,
                label,
            } => {
                let id = parse_item(&item)?;
                let cred = parse_credential(&credential_id)?;
                vault.gate(&id, prompts).await?;
                let mut c = vault.client().await;
                let v = locate(&c, &id)?;
                match c.passkey_rename(v, id, &cred, &label, true).await {
                    Ok(Some(_)) => {
                        vault.save(&c)?;
                        vault.changed(&c);
                    }
                    Ok(None) => {}
                    Err(e) => return Err(self.write_error(vault, &c, &e).await),
                }
                Ok(Reply::ItemSaved {
                    item: id.to_b64url(),
                    revision: revision(&c, &v, &id),
                })
            }
            Request::PasskeyDelete {
                item,
                credential_id,
            } => {
                self.passkey_delete(vault, prompts, &item, &credential_id)
                    .await
            }
            _ => Err(internal("not an authenticator request")),
        }
    }

    async fn write_error(
        &self,
        vault: &Vault<T>,
        c: &DaemonClient<T>,
        e: &ClientError,
    ) -> IpcError {
        match local(e) {
            Some(err) => err,
            None => vault.note_error(c, e).await,
        }
    }

    async fn otp_add(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        item: Option<String>,
        target: Option<String>,
        uri: SecretField,
    ) -> Result<Reply, IpcError> {
        let uri = uri.into_secret_string().ok_or_else(|| bad("not UTF-8"))?;
        let cfg = parse_otpauth_uri(uri.expose_secret()).map_err(|e| bad(e.code()))?;
        drop(uri);
        let otp = cfg.to_model();
        let now = now_ms();
        let Some(item) = item else {
            // A new login, titled by the issuer, else the label.
            let vault_id = parse_vault(
                target
                    .as_deref()
                    .ok_or_else(|| bad("vault_choice_required"))?,
            )?;
            let title = cfg
                .issuer
                .clone()
                .or_else(|| cfg.label.clone())
                .filter(|t| !t.trim().is_empty())
                .unwrap_or_else(|| pvault_core::import::migration::MIGRATION_UNTITLED.to_owned());
            let lo = LoginOverview {
                otp_kind: Some(otp.kind.clone()),
                ..LoginOverview::default()
            };
            let ld = LoginDetails {
                otp: Some(otp),
                ..LoginDetails::default()
            };
            let ov = Overview::new(CommonOverview::new(title, now), OverviewBody::Login(lo));
            let det = Details::new(CommonDetails::default(), DetailsBody::Login(ld));
            let edit = {
                let c = vault.client().await;
                refuse_record_lookalike(&c, &vault_id, &ov)?;
                ItemEdit::new_item(vault_id, &ov, &det).map_err(ce)?
            };
            let id = edit.item_id;
            let (item, revision) = vault.commit(vault_id, id, vec![edit]).await?;
            return Ok(Reply::ItemSaved { item, revision });
        };
        let id = parse_item(&item)?;
        vault.gate(&id, prompts).await?;
        let (v, edit) = {
            let c = vault.client().await;
            let v = locate(&c, &id)?;
            let base = c.edit_base(&v, &id).map_err(ce)?;
            let (mut ov, mut det) = base.parts().map_err(ce)?;
            let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&mut ov.body, &mut det.body)
            else {
                return Err(bad("not_a_login"));
            };
            lo.otp_kind = Some(otp.kind.clone());
            ld.otp = Some(otp);
            ov.common.updated_at = now;
            (v, ItemEdit::update(base, &ov, &det).map_err(ce)?)
        };
        let (item, revision) = vault.commit(v, id, vec![edit]).await?;
        Ok(Reply::ItemSaved { item, revision })
    }

    async fn migration_apply(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        plan_id: u64,
        choices: &[MigrationRowChoice],
    ) -> Result<Reply, IpcError> {
        // Every choice is checked first: on an error the plan stays as it was.
        let check = |plan: &MigrationPlan| -> Result<Vec<(usize, MigrationChoice)>, IpcError> {
            let mut set = Vec::new();
            for ch in choices {
                let row = usize::try_from(ch.row).unwrap_or(usize::MAX);
                if !matches!(
                    plan.rows.get(row).map(|r| &r.target),
                    Some(MigrationTarget::Conflict { .. })
                ) {
                    return Err(bad(format!("row {} is not a conflict", ch.row)));
                }
                let c = match ch.choice {
                    MigrationChoiceView::Skip => MigrationChoice::Skip,
                    MigrationChoiceView::NewLogin => MigrationChoice::NewLogin,
                    MigrationChoiceView::Unknown => return Err(bad("unknown choice")),
                };
                set.push((row, c));
            }
            Ok(set)
        };
        let (vault_id, targets) = {
            let plans = vault.migrations.lock().unwrap_or_else(|e| e.into_inner());
            let (vault_id, plan) = plans
                .get(&plan_id)
                .ok_or_else(|| bad("no such migration plan"))?;
            check(plan)?;
            let targets: Vec<ItemId> = plan.rows.iter().filter_map(|r| r.add_to()).collect();
            (*vault_id, targets)
        };
        // D24 (final review L2): writing a code into a sensitive login needs the re-auth, as
        // `OtpAdd` asks it; once for the whole import, before anything is written. Refused: the
        // plan stays for another try.
        let sensitive = {
            let c = vault.client().await;
            c.overviews(&vault_id)
                .map_err(ce)?
                .into_iter()
                .find(|(id, ov)| targets.contains(id) && ov.common.sensitive)
                .map(|(id, _)| id)
        };
        if let Some(id) = sensitive {
            vault.gate(&id, prompts).await?;
        }
        let plan = {
            let mut plans = vault.migrations.lock().unwrap_or_else(|e| e.into_inner());
            let (_, plan) = plans
                .get_mut(&plan_id)
                .ok_or_else(|| bad("no such migration plan"))?;
            for (row, c) in check(plan)? {
                plan.set_choice(row, c);
            }
            plans
                .remove(&plan_id)
                .ok_or_else(|| bad("no such migration plan"))?
                .1
        };
        let mut c = vault.client().await;
        let mut applied = match c.commit_migration(vault_id, &plan).await {
            Ok(a) => a,
            Err(e) => return Err(self.write_error(vault, &c, &e).await),
        };
        // What was committed is saved also when a later chunk failed.
        vault.save(&c)?;
        vault.changed(&c);
        let cause = match applied.failed.take() {
            Some(e) => Some(self.write_error(vault, &c, &e).await),
            None => None,
        };
        applied_reply(&applied, cause)
    }

    async fn passkey_delete(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        item: &str,
        credential_id: &str,
    ) -> Result<Reply, IpcError> {
        let id = parse_item(item)?;
        let cred = parse_credential(credential_id)?;
        let (sensitive, rp_id, user) = {
            let c = vault.client().await;
            let v = locate(&c, &id)?;
            let (ov, _) = c.item(&v, &id).map_err(ce)?;
            let p = c
                .passkey_list(&v, &id)
                .map_err(ce)?
                .into_iter()
                .find(|p| p.credential_id == cred)
                .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "passkey_no_credential"))?;
            (ov.common.sensitive, p.rp_id, p.user_name)
        };
        let clean = pvault_native::ipc::text::clean;
        // AP-D2 / TM-R65: the D66 user verification as for a create (the master password, also
        // D24's re-auth, for a sensitive login). Always asked: a delete can't be undone.
        let verified = self
            .verify(
                vault,
                prompts,
                true,
                sensitive,
                &format!(
                    "delete the passkey for {} ({})",
                    clean(&rp_id),
                    clean(&user)
                ),
            )
            .await?;
        let mut c = vault.client().await;
        let v = locate(&c, &id)?;
        if let Err(e) = c.passkey_delete(v, id, &cred, verified.reauth).await {
            return Err(self.write_error(vault, &c, &e).await);
        }
        vault.save(&c)?;
        vault.changed(&c);
        tracing::info!(item = %id.to_b64url(), "passkey deleted");
        Ok(Reply::ItemSaved {
            item: id.to_b64url(),
            revision: revision(&c, &v, &id),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pvault_core::client::TransportError;

    fn id(b: u8) -> ItemId {
        ItemId::from_bytes([b; 16])
    }

    #[test]
    fn a_partial_migration_write_is_an_error_with_the_counts() {
        let mut a = MigrationApplied {
            created: vec![id(1), id(2)],
            updated: vec![id(3)],
            skipped: vec![4],
            conflict_copies: vec![id(5)],
            ..Default::default()
        };
        let Ok(Reply::ImportApplied {
            created,
            updated,
            skipped,
        }) = applied_reply(&a, None)
        else {
            panic!()
        };
        assert_eq!(
            (created, updated, skipped),
            (3, 1, 1),
            "copies are new logins"
        );
        // A later chunk failed: never success.
        a.failed = Some(ClientError::Transport(TransportError::Timeout));
        let cause = super::super::errors::ipc(a.failed.as_ref().unwrap());
        let e = applied_reply(&a, Some(cause)).unwrap_err();
        assert_eq!(e.code, ErrorCode::Timeout);
        assert!(
            e.message
                .starts_with("migration_partial: created=2 updated=1 conflict_copies=1 skipped=1;"),
            "{}",
            e.message
        );
    }
}
