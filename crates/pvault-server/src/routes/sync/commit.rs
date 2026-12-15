//! Chain writes: `POST /v1/vaults/{vault_id}/commit` (api.md §5.3), `POST /v1/account/commit`
//! (§5.3, restore §5.2a) and `POST /v1/account/rotate-keys` (§4.15). Each is one `BEGIN IMMEDIATE`
//! transaction: compare-and-swap on the stored head(s), the manifests verified with the core
//! ([`super::verify`]), then the rows.

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use pvault_core::device::SessionId;
use pvault_core::encoding::{AccountId, VaultId, encode_b64url};
use pvault_core::kdf::server::recovery_auth_hash;
use pvault_core::manifest::{AccountManifest, AccountManifestKind, ChainPoint};
use rusqlite::params;
use serde_json::{Value, json};

use super::account::{check_auth_key, store_account_manifest, unchanged_vaults};
use super::common::{hash_new_secret, record_ok, refuse_if_restore_pending};
use super::store::{self, VaultRole};
use super::vault_write::{self, Base, EpochRule};
use super::verify::{
    self, CheckpointRule, ExpectedFields, ExpectedVault, check_fields, check_vault_entries,
    invalid, require, sha256,
};
use super::wire::{AccountCommitBody, RotateKeysBody, VaultCommitBody, VaultPath};
use crate::auth::device_sig::{AccountCommitOp, DeviceOp, RotateKeysOp};
use crate::auth::session::Authed;
use crate::auth::stepup;
use crate::db::actions::Kind;
use crate::db::sessions::SessionKind;
use crate::db::{accounts, meta};
use crate::error::{ApiError, ApiResult};
use crate::http::encoding::{ApiJson, ApiPath};
use crate::http::limits;
use crate::http::role::{NativeOnly, NativeOrExtension};
use crate::keyless::claim::{self, Claimable};
use crate::routes::misc::push::Alert;
use crate::state::AppState;

/// At most this many vault creates or deletes per `account/commit` (not in the spec; bounds the work
/// of one request the way `PUTS_PER_COMMIT` does).
pub const VAULT_OPS_PER_COMMIT: usize = 16;

fn heads_json(seq: i64, hash: &[u8; 32]) -> Value {
    json!({ "head_seq": seq, "head_hash": encode_b64url(hash) })
}

fn bad(reason: &'static str) -> ApiError {
    ApiError::bad_request().with_details(json!({ "reason": reason }))
}

/// Every account with a grant on one of `vaults` (they get the WebSocket `vault` nudge, api.md §18.5).
fn grantees(
    c: &rusqlite::Connection,
    vaults: impl IntoIterator<Item = VaultId>,
) -> ApiResult<BTreeSet<AccountId>> {
    let mut st = c.prepare("SELECT account_id FROM vault_grants WHERE vault_id = ?1")?;
    let mut out = BTreeSet::new();
    for v in vaults {
        let rows = st
            .query_map([&v.as_bytes()[..]], |r| {
                crate::db::get_id::<AccountId>(r, "account_id")
            })?
            .collect::<Result<Vec<_>, _>>()?;
        out.extend(rows);
    }
    Ok(out)
}

/// The `vault` nudge to every account in `accounts`, except the committing session's own sockets.
fn nudge_vault(state: &AppState, accounts: &BTreeSet<AccountId>, committer: SessionId) {
    for a in accounts {
        state.paste_hub.vault(a, Some(committer));
    }
}

/// `POST /v1/vaults/{vault_id}/commit` (api.md §5.3, §8 row 35): session, native or extension.
pub async fn vault_commit(
    State(state): State<AppState>,
    a: Authed<NativeOrExtension>,
    ApiPath(VaultPath { vault_id }): ApiPath<VaultPath>,
    ApiJson(body): ApiJson<VaultCommitBody>,
) -> ApiResult<ApiJson<Value>> {
    a.require_active()?;
    let ctx = a.0.clone();
    let committer = ctx.session_id;
    let now = state.now();
    // Keyless `policy` claim (api.md §19.1 row 26, orchestrator decision 2026-11-25): `action_id`
    // and `params_hash` come together, on a commit that writes a `vault_settings` item.
    let claim = match (body.action_id.as_ref(), body.params_hash.as_ref()) {
        (None, None) => None,
        (Some(id), Some(h)) => {
            let writes_settings = body
                .puts
                .iter()
                .any(|p| p.record.item_type == vault_write::VAULT_SETTINGS_TYPE);
            if !writes_settings {
                return Err(bad("action_id"));
            }
            Some((id.0, h.0))
        }
        (Some(_), None) => return Err(bad("params_hash")),
        (None, Some(_)) => return Err(bad("action_id")),
    };
    let pol = state.config.policy.clone();
    let out = state
        .db
        .write(move |c| {
            refuse_if_restore_pending(c)?;
            // Step 1: vault role.
            let access = store::vault_access(c, &ctx.account_id, &vault_id)?
                .ok_or_else(ApiError::not_found)?;
            if !access.role.can_write() {
                return Err(ApiError::forbidden().with_details(json!({ "reason": "vault_role" })));
            }
            if let Some((id, declared)) = claim {
                // The account's own vault only; then the claim (ready, this device the initiator,
                // within `claim_until`, kind `policy`) and the declared hash against the fixed one.
                // The server can't see the record (ciphertext): the hash it compares is the client's
                // declaration; other devices verify the record itself (data-model §20.1).
                if access.role != VaultRole::Owner {
                    return Err(
                        ApiError::forbidden().with_details(json!({ "reason": "vault_role" }))
                    );
                }
                let row = crate::keyless::actions::claim(c, &ctx, &pol, Kind::Policy, &id, now)?;
                let fixed = row
                    .params
                    .as_ref()
                    .and_then(|p| p.get("params_hash"))
                    .and_then(Value::as_str)
                    .ok_or_else(ApiError::action_params_mismatch)?;
                if fixed != encode_b64url(&declared) {
                    return Err(ApiError::action_params_mismatch());
                }
            }
            let head = verify::stored_vault_head(c, &access)?;
            let view = verify::load_view(c, &ctx.account_id)?;
            let plan = vault_write::prepare(
                c,
                &view.state,
                &vault_id,
                Base::Existing {
                    access: &access,
                    head: &head,
                    base_seq: body.base_seq,
                },
                &body.manifest.0,
                body.puts,
                body.deletes,
                EpochRule::Current,
                limits::PUTS_PER_COMMIT,
                now,
            )?;
            vault_write::apply(c, &plan, None, &ctx.device_id, now)?;
            Ok((
                heads_json(plan.seq(), plan.manifest.hash()),
                grantees(c, [vault_id])?,
            ))
        })
        .await?;
    let (out, notify) = out;
    nudge_vault(&state, &notify, committer);
    Ok(ApiJson(out))
}

/// `POST /v1/account/commit` (api.md §5.3, §5.2a, §8 row 27): session + DO 0x08, native. Kind 0x00
/// (vault create/delete, checkpoint refresh); kind 0x02 (restore) only while `restore_pending` is set,
/// with an `mp` session, `auth_key` and step-up `restore`.
pub async fn account_commit(
    State(state): State<AppState>,
    a: Authed<NativeOnly>,
    op: DeviceOp<AccountCommitOp, Claimable<AccountCommitBody>>,
) -> ApiResult<Response> {
    a.require_active()?;
    let DeviceOp { msg, body, .. } = op;
    // Keyless restore (api.md §19.1 row 27, as the other claim kinds): `{auth_key}` alone starts the
    // `restore` action; the restore body plus `action_id` finishes it.
    let (body, action_id) = match body {
        Claimable::Start { auth_key } => {
            a.require_kind(&[SessionKind::Mp])?;
            let has_pending = state.db.read(meta::restore_pending).await?.is_some();
            if !has_pending {
                return Err(
                    ApiError::forbidden().with_details(json!({ "reason": "no_restore_pending" }))
                );
            }
            return claim::start(&state, &a.0, Kind::Restore, auth_key).await;
        }
        Claimable::Op { body, action_id } => (body, action_id),
    };
    let kind = AccountManifest::decode(&body.account_manifest.0)
        .map_err(invalid)?
        .body()
        .kind;
    let is_restore = kind == AccountManifestKind::Restore;
    match (is_restore, body.auth_key) {
        (true, Some(k)) => {
            a.require_kind(&[SessionKind::Mp])?;
            let key = k.into_auth_key();
            check_auth_key(&state, &a, &key).await?;
        }
        (true, None) => return Err(bad("auth_key")),
        (false, Some(_)) => return Err(bad("auth_key")),
        (false, None) => {}
    }
    if action_id.is_some() && !is_restore {
        return Err(bad("action_id"));
    }
    let pol = state.config.policy.clone();
    let ctx = a.0.clone();
    let committer = ctx.session_id;
    let now = state.now();
    let (base_seq, manifest, creates, deletes) = (
        body.base_seq,
        body.account_manifest.0,
        body.vault_creates,
        body.vault_deletes,
    );
    // Vault creates, deletes and a restore change vaults: `vault` nudge (api.md §18.5) to the account
    // and to every grantee of a deleted (or, for a restore, any live) vault.
    let vaults_changed = is_restore || !creates.is_empty() || !deletes.is_empty();
    let account = ctx.account_id;
    let (out, mut notify) = state
        .db
        .write(move |c| {
            match action_id {
                Some(id) => {
                    claim::refuse_if_recovery_open(c, &ctx.account_id)?;
                    crate::keyless::actions::claim(c, &ctx, &pol, Kind::Restore, &id, now)?;
                }
                None if is_restore
                    && crate::keyless::mode(c, &ctx.account_id)?
                        == crate::keyless::Mode::Keyless =>
                {
                    return Err(ApiError::keyless_account()
                        .with_details(json!({ "use": "delayed_action" })));
                }
                None => {
                    stepup::check_and_consume(c, &ctx.session_id, &msg, is_restore, false, now)?;
                }
            }
            if is_restore {
                if meta::restore_pending(c)?.is_none() {
                    return Err(ApiError::forbidden()
                        .with_details(json!({ "reason": "no_restore_pending" })));
                }
            } else {
                refuse_if_restore_pending(c)?;
            }
            let view = verify::load_view(c, &ctx.account_id)?;
            if i64::try_from(base_seq) != Ok(view.head_seq()) {
                return Err(ApiError::manifest_conflict(view.head_seq()));
            }
            let outcome = verify::verify_account_next(&view, &manifest)?;
            let m = &outcome.head;
            // Kind 0x01 only via rotate-keys.
            require(m.body().kind != AccountManifestKind::KeyTransition, "kind")?;
            check_fields(
                m.body(),
                &ExpectedFields {
                    kdf_params: &view.account.kdf_params,
                    recovery_gen: u32::try_from(view.account.recovery_gen)
                        .map_err(|_| ApiError::internal())?,
                    bundle_kek_hash: sha256(&view.account.bundle_kek),
                    bundle_recovery_hash: sha256(&view.account.bundle_recovery),
                    user_kem_pk: Some(&view.account.user_kem_pk),
                },
            )?;
            if is_restore {
                require(creates.is_empty() && deletes.is_empty(), "vault_list")?;
            }
            if creates.len() > VAULT_OPS_PER_COMMIT || deletes.len() > VAULT_OPS_PER_COMMIT {
                return Err(ApiError::too_large().with_details(json!({ "reason": "vault_ops" })));
            }
            let total_puts: usize = creates.iter().map(|v| v.puts.len()).sum();
            if total_puts > limits::PUTS_PER_COMMIT {
                return Err(ApiError::too_large().with_details(json!({ "reason": "puts" })));
            }

            let mut expected = unchanged_vaults(c, &view)?;
            let live = store::live_vaults(c, &ctx.account_id)?;
            let notify = if is_restore {
                grantees(c, live.keys().copied())?
            } else {
                grantees(c, deletes.iter().copied())?
            };
            let mut seen = BTreeSet::new();
            for d in &deletes {
                if !seen.insert(*d) {
                    return Err(bad("duplicate_vault"));
                }
                let v = live.get(d).ok_or_else(ApiError::not_found)?;
                if v.role != VaultRole::Owner {
                    return Err(
                        ApiError::forbidden().with_details(json!({ "reason": "vault_role" }))
                    );
                }
                expected.remove(d);
            }
            let mut plans = Vec::with_capacity(creates.len());
            let mut written: BTreeMap<VaultId, ChainPoint> = BTreeMap::new();
            for v in creates {
                if !seen.insert(v.vault_id) {
                    return Err(bad("duplicate_vault"));
                }
                if store::vault_id_used(c, &v.vault_id)? {
                    return Err(verify::invalid_reason("vault_id_used"));
                }
                let plan = vault_write::prepare(
                    c,
                    &outcome.state,
                    &v.vault_id,
                    Base::New,
                    &v.vault_manifest.0,
                    v.puts,
                    Vec::new(),
                    EpochRule::Any,
                    limits::PUTS_PER_COMMIT,
                    now,
                )?;
                expected.insert(
                    v.vault_id,
                    ExpectedVault {
                        vault_key_epoch: plan.vault_key_epoch(),
                        grant_hash: sha256(&v.grant.0),
                        head: plan.point(),
                    },
                );
                written.insert(v.vault_id, plan.point());
                plans.push((plan, v.grant.0));
            }
            check_vault_entries(
                c,
                m.body(),
                view.head.body(),
                &expected,
                &written,
                if is_restore {
                    CheckpointRule::Head
                } else {
                    CheckpointRule::StoredOrUnchanged
                },
            )?;

            let seq = store_account_manifest(c, &ctx, m, now)?;
            for (plan, grant) in &plans {
                vault_write::apply(
                    c,
                    plan,
                    Some((&ctx.account_id, &grant[..])),
                    &ctx.device_id,
                    now,
                )?;
                record_ok(
                    c,
                    &ctx,
                    now,
                    "vault_created",
                    json!({ "vault_id": plan.vault_id, "seq": seq }),
                    true,
                    None,
                )?;
            }
            for d in &deletes {
                store::delete_vault(c, d, &ctx.device_id, now)?;
                record_ok(
                    c,
                    &ctx,
                    now,
                    "vault_deleted",
                    json!({ "vault_id": d, "seq": seq }),
                    true,
                    None,
                )?;
            }
            if is_restore {
                super::restore::on_acknowledged(c, &ctx.account_id, now)?;
                let abandoned = m.body().abandoned.map_or(0, |p| p.seq);
                record_ok(
                    c,
                    &ctx,
                    now,
                    "restore_acknowledged",
                    json!({ "seq": seq, "abandoned_seq": abandoned }),
                    true,
                    Some(Alert::RestoreAcknowledged),
                )?;
            }
            Ok((heads_json(seq, m.hash()), notify))
        })
        .await?;
    if vaults_changed {
        notify.insert(account);
        nudge_vault(&state, &notify, committer);
    }
    Ok(ApiJson(out).into_response())
}

/// `POST /v1/account/rotate-keys` (api.md §4.15, §8 row 28): session + AK + DO 0x09 + SU(rotate_keys),
/// native. Kind 0x01 = user-key rotation (new keys, both bundles, a new kit, a new grant and vault
/// manifest for **every** vault, `signer_epoch = e + 1`, checkpoints = those heads); kind 0x00 = vault-
/// key rotation only (listed vaults get `vault_key_epoch + 1` or a new grant, every item re-wrapped).
pub async fn rotate_keys(
    State(state): State<AppState>,
    a: Authed<NativeOnly>,
    op: DeviceOp<RotateKeysOp, Claimable<RotateKeysBody>>,
) -> ApiResult<Response> {
    a.require_active()?;
    let DeviceOp { msg, body, .. } = op;
    let (body, action_id) = match body {
        Claimable::Start { auth_key } => {
            return claim::start(&state, &a.0, Kind::RotateKeys, auth_key).await;
        }
        Claimable::Op { body, action_id } => (body, action_id),
    };
    let pol = state.config.policy.clone();
    let kind = AccountManifest::decode(&body.account_manifest.0)
        .map_err(invalid)?
        .body()
        .kind;
    let transition = match kind {
        AccountManifestKind::KeyTransition => true,
        AccountManifestKind::Normal => false,
        AccountManifestKind::Restore => return Err(verify::invalid_reason("kind")),
    };
    let new_blobs = match (
        body.bundle_kek,
        body.bundle_recovery,
        body.recovery_auth_key,
    ) {
        (Some(k), Some(r), Some(rak)) if transition => Some((k.0, r.0, rak)),
        (None, None, None) if !transition => None,
        _ => return Err(bad("bundles")),
    };
    if body.vaults.is_empty() {
        return Err(bad("vaults"));
    }
    let key = body.auth_key.into_auth_key();
    check_auth_key(&state, &a, &key).await?;
    drop(key);
    let new_blobs = match new_blobs {
        Some((k, r, rak)) => {
            let rak = rak.into_recovery_auth_key();
            let h = hash_new_secret(&state, move |rng| recovery_auth_hash(&rak, rng)).await?;
            Some((k, r, h))
        }
        None => None,
    };
    let ctx = a.0.clone();
    let committer = ctx.session_id;
    let now = state.now();
    let (base_seq, manifest, vaults, paste_root) = (
        body.base_seq,
        body.account_manifest.0,
        body.vaults,
        body.paste_root,
    );
    let out = state
        .db
        .write(move |c| {
            let claimed = claim::authorize(c, &ctx, &pol, Kind::RotateKeys, action_id.as_ref(), &msg, now)?;
            if claimed.is_some() {
                crate::keyless::actions::supersede_after(c, &ctx.account_id, Kind::RotateKeys, now, now)?;
            }
            refuse_if_restore_pending(c)?;
            let view = verify::load_view(c, &ctx.account_id)?;
            if i64::try_from(base_seq) != Ok(view.head_seq()) {
                return Err(ApiError::manifest_conflict(view.head_seq()));
            }
            let outcome = verify::verify_account_next(&view, &manifest)?;
            let m = &outcome.head;
            require(m.body().kind == kind, "kind")?;
            let rgen = u32::try_from(view.account.recovery_gen).map_err(|_| ApiError::internal())?;
            match &new_blobs {
                Some((k, r, _)) => check_fields(
                    m.body(),
                    &ExpectedFields {
                        kdf_params: &view.account.kdf_params,
                        recovery_gen: rgen.checked_add(1).ok_or_else(ApiError::internal)?,
                        bundle_kek_hash: sha256(k),
                        bundle_recovery_hash: sha256(r),
                        user_kem_pk: None,
                    },
                )?,
                None => check_fields(
                    m.body(),
                    &ExpectedFields {
                        kdf_params: &view.account.kdf_params,
                        recovery_gen: rgen,
                        bundle_kek_hash: sha256(&view.account.bundle_kek),
                        bundle_recovery_hash: sha256(&view.account.bundle_recovery),
                        user_kem_pk: Some(&view.account.user_kem_pk),
                    },
                )?,
            }

            let live = store::live_vaults(c, &ctx.account_id)?;
            let listed: BTreeSet<VaultId> = vaults.iter().map(|v| v.vault_id).collect();
            if listed.len() != vaults.len() {
                return Err(bad("duplicate_vault"));
            }
            if transition {
                // crypto §5.4 step 1: one vault manifest (and one new grant) per vault.
                require(listed == live.keys().copied().collect(), "vault_list")?;
            }
            let mut expected = unchanged_vaults(c, &view)?;
            let mut written = BTreeMap::new();
            let mut plans = Vec::with_capacity(vaults.len());
            for v in vaults {
                let access = live.get(&v.vault_id).ok_or_else(ApiError::not_found)?;
                if !access.role.can_write() {
                    return Err(ApiError::forbidden().with_details(json!({ "reason": "vault_role" })));
                }
                let head = verify::stored_vault_head(c, access)?;
                let plan = vault_write::prepare(
                    c,
                    &outcome.state,
                    &v.vault_id,
                    Base::Existing {
                        access,
                        head: &head,
                        base_seq: v.base_seq,
                    },
                    &v.manifest.0,
                    v.puts,
                    v.deletes,
                    EpochRule::CurrentOrNext,
                    limits::ITEMS_PER_VAULT as usize,
                    now,
                )?;
                expected.insert(
                    v.vault_id,
                    ExpectedVault {
                        vault_key_epoch: plan.vault_key_epoch(),
                        grant_hash: sha256(&v.grant.0),
                        head: plan.point(),
                    },
                );
                written.insert(v.vault_id, plan.point());
                plans.push((plan, v.grant.0));
            }
            check_vault_entries(
                c,
                m.body(),
                view.head.body(),
                &expected,
                &written,
                if transition {
                    CheckpointRule::Head
                } else {
                    CheckpointRule::StoredOrUnchanged
                },
            )?;

            let seq = store_account_manifest(c, &ctx, m, now)?;
            let b = m.body();
            if let Some((k, r, rak_hash)) = &new_blobs {
                c.execute(
                    "UPDATE accounts SET user_key_epoch = ?2, user_kem_pk = ?3, user_ed25519_pk = ?4,
                                         bundle_kek = ?5, bundle_recovery = ?6, recovery_auth_hash = ?7,
                                         recovery_gen = ?8, kit_generated_at = ?9
                     WHERE account_id = ?1",
                    params![
                        &ctx.account_id.as_bytes()[..],
                        i64::from(b.user_key_epoch),
                        &b.user_kem_pk[..],
                        &b.user_ed25519_pk[..],
                        &k[..],
                        &r[..],
                        rak_hash,
                        i64::from(b.recovery_gen),
                        now
                    ],
                )?;
                accounts::insert_epoch_key(
                    c,
                    &ctx.account_id,
                    i64::from(b.user_key_epoch),
                    &b.user_ed25519_pk,
                    seq,
                )?;
            }
            let mut heads = Vec::with_capacity(plans.len());
            for (plan, grant) in &plans {
                vault_write::apply(c, plan, None, &ctx.device_id, now)?;
                store::set_grant(
                    c,
                    &plan.vault_id,
                    &ctx.account_id,
                    i64::from(plan.vault_key_epoch()),
                    grant,
                )?;
                heads.push(json!({
                    "vault_id": plan.vault_id,
                    "head_seq": plan.seq(),
                    "head_hash": encode_b64url(plan.manifest.hash()),
                }));
            }
            if transition {
                crate::routes::recovery::supersede_open(c, &ctx.account_id, now)?;
            }
            let paste_root_stored = crate::routes::pastes::root::apply_rotation_paste_root(
                c,
                &ctx,
                now,
                transition,
                b.user_key_epoch,
                paste_root.as_ref(),
            )?;
            let mut notify = grantees(c, plans.iter().map(|(p, _)| p.vault_id))?;
            notify.insert(ctx.account_id);
            record_ok(
                c,
                &ctx,
                now,
                "keys_rotated",
                json!({
                    "seq": seq,
                    "user_key_epoch": b.user_key_epoch,
                    "user_key": transition,
                    "vaults": heads.len(),
                }),
                true,
                Some(Alert::KeysRotated),
            )?;
            let mut out = heads_json(seq, m.hash());
            out["vaults"] = Value::Array(heads);
            if let Some(stored) = paste_root_stored {
                out["paste_root_stored"] = Value::Bool(stored);
            }
            Ok((out, notify))
        })
        .await?;
    let (out, notify) = out;
    nudge_vault(&state, &notify, committer);
    Ok(ApiJson(out).into_response())
}
