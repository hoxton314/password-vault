//! `POST /v1/account/password` (api.md §4.14), `/recovery-kit` (§4.13) and `/policy` (§4.15): each one
//! transaction with the device-op signature (verified by the extractor), the `AuthKey` (verified
//! before the transaction, Argon2id off the DB lock) and the step-up (consumed inside it).

use std::collections::BTreeMap;

use axum::extract::State;
use pvault_core::encoding::{VaultId, encode_b64url};
use pvault_core::kdf::KdfParams;
use pvault_core::kdf::server::{auth_hash, recovery_auth_hash};
use pvault_core::manifest::AccountManifestKind;
use rusqlite::{Connection, params};
use serde_json::{Value, json};

use super::common::{hash_new_secret, record_ok, refuse_if_restore_pending};
use super::store;
use super::verify::{
    self, CheckpointRule, ExpectedFields, ExpectedVault, ServerView, check_fields,
    check_vault_entries, require, sha256,
};
use super::wire::{PasswordBody, PolicyBody, RecoveryKitBody};
use crate::auth::authkey::{AuthKeyCheck, verify_auth_key};
use crate::auth::device_sig::{AccountPasswordOp, AccountPolicyOp, DeviceOp, RecoveryKitOp};
use crate::auth::session::{Authed, SessionCtx};
use crate::auth::stepup;
use crate::db::accounts::MP_MAX_AGE_RANGE_S;
use crate::db::actions::Kind;
use crate::db::manifests;
use crate::db::sessions::{self, EndReason, SessionKind};
use crate::error::{ApiError, ApiResult};
use crate::http::encoding::ApiJson;
use crate::http::role::NativeOnly;
use crate::keyless::claim::{self, Claimable};
use crate::routes::misc::push::Alert;
use crate::state::AppState;
use axum::response::{IntoResponse, Response};

/// `AuthKey` check for a device-signed account operation (counts toward the per-device cap).
pub async fn check_auth_key(
    state: &AppState,
    ctx: &SessionCtx,
    key: &pvault_core::kdf::AuthKey,
) -> ApiResult<()> {
    verify_auth_key(
        state,
        AuthKeyCheck {
            account_id: ctx.account_id,
            node: &ctx.node,
            auth_key: key,
            signed_by_device: Some(ctx.device_id),
        },
    )
    .await
}

/// Every live vault, unchanged by this write: what the new account manifest must list.
pub fn unchanged_vaults(
    conn: &Connection,
    view: &ServerView,
) -> ApiResult<BTreeMap<VaultId, ExpectedVault>> {
    store::live_vaults(conn, &view.account.account_id)?
        .into_values()
        .map(|v| {
            let head = verify::stored_vault_head(conn, &v)?;
            let epoch = u32::try_from(v.vault_key_epoch).map_err(|_| ApiError::internal())?;
            Ok((
                v.vault_id,
                ExpectedVault {
                    vault_key_epoch: epoch,
                    grant_hash: v.grant_hash(),
                    head: verify::point(&head),
                },
            ))
        })
        .collect()
}

/// Stores a verified account manifest.
pub fn store_account_manifest(
    conn: &Connection,
    ctx: &SessionCtx,
    m: &pvault_core::manifest::AccountManifest,
    now: i64,
) -> ApiResult<i64> {
    let seq = i64::try_from(m.body().seq).map_err(|_| ApiError::bad_request())?;
    manifests::insert_account_manifest(
        conn,
        &ctx.account_id,
        seq,
        m.body().kind.to_byte(),
        i64::from(m.body().user_key_epoch),
        m.bytes(),
        m.hash(),
        &ctx.device_id,
        now,
    )?;
    Ok(seq)
}

fn heads_json(seq: i64, hash: &[u8; 32]) -> Value {
    json!({ "head_seq": seq, "head_hash": encode_b64url(hash) })
}

fn recovery_gen_u32(v: i64) -> ApiResult<u32> {
    u32::try_from(v).map_err(|_| ApiError::internal())
}

/// `POST /v1/account/password` (api.md §4.14, §8 row 24): mp + AK + DO 0x05 + SU(mp_change), native.
/// Also the `KdfParams` upgrade (same MP, higher parameters).
pub async fn password(
    State(state): State<AppState>,
    a: Authed<NativeOnly>,
    op: DeviceOp<AccountPasswordOp, Claimable<PasswordBody>>,
) -> ApiResult<Response> {
    a.require_kind(&[SessionKind::Mp])?;
    a.require_active()?;
    let DeviceOp { msg, body, .. } = op;
    let (body, action_id) = match body {
        Claimable::Start { auth_key } => {
            return claim::start(&state, &a.0, Kind::MpChange, auth_key).await;
        }
        Claimable::Op { body, action_id } => (body, action_id),
    };
    let pol = state.config.policy.clone();
    let kdf = KdfParams::from_bytes(&body.kdf_params.0).map_err(|_| ApiError::bad_request())?;
    kdf.check_bounds()
        .map_err(|e| ApiError::kdf_below_floor().with_details(json!({ "reason": e.code() })))?;
    let current = body.current_auth_key.into_auth_key();
    check_auth_key(&state, &a, &current).await?;
    drop(current);
    let new_key = body.auth_key.into_auth_key();
    let new_hash = hash_new_secret(&state, move |rng| auth_hash(&new_key, rng)).await?;
    let ctx = a.0.clone();
    let now = state.now();
    let (kdf_bytes, bundle_kek, manifest) = (
        body.kdf_params.0,
        body.bundle_kek.0,
        body.account_manifest.0,
    );
    let out = state
        .db
        .write(move |c| {
            let claimed = claim::authorize(c, &ctx, &pol, Kind::MpChange, action_id.as_ref(), &msg, now)?;
            if claimed.is_some() {
                crate::keyless::actions::supersede_after(c, &ctx.account_id, Kind::MpChange, now, now)?;
            }
            refuse_if_restore_pending(c)?;
            let view = verify::load_view(c, &ctx.account_id)?;
            let outcome = verify::verify_account_next(&view, &manifest)?;
            let m = &outcome.head;
            require(m.body().kind == AccountManifestKind::Normal, "kind")?;
            check_fields(
                m.body(),
                &ExpectedFields {
                    kdf_params: &kdf_bytes,
                    recovery_gen: recovery_gen_u32(view.account.recovery_gen)?,
                    bundle_kek_hash: sha256(&bundle_kek),
                    bundle_recovery_hash: sha256(&view.account.bundle_recovery),
                    user_kem_pk: Some(&view.account.user_kem_pk),
                },
            )?;
            check_vault_entries(
                c,
                m.body(),
                view.head.body(),
                &unchanged_vaults(c, &view)?,
                &BTreeMap::new(),
                CheckpointRule::StoredOrUnchanged,
            )?;
            let seq = store_account_manifest(c, &ctx, m, now)?;
            c.execute(
                "UPDATE accounts SET kdf_params = ?2, auth_hash = ?3, bundle_kek = ?4, mp_changed_at = ?5
                 WHERE account_id = ?1",
                params![
                    &ctx.account_id.as_bytes()[..],
                    &kdf_bytes[..],
                    new_hash,
                    &bundle_kek[..],
                    now
                ],
            )?;
            // This session continues; every other one ends; other devices need the MP again.
            sessions::end_for_account_except(
                c,
                &ctx.account_id,
                Some(&ctx.session_id),
                now,
                EndReason::MpChanged,
            )?;
            crate::db::devices::clear_mp_login_except(c, &ctx.account_id, &ctx.device_id)?;
            c.execute(
                "UPDATE devices SET last_mp_login_at = ?2 WHERE device_id = ?1",
                params![&ctx.device_id.as_bytes()[..], now],
            )?;
            let old = KdfParams::from_bytes(&view.account.kdf_params).ok();
            let kdf_changed = old.is_none_or(|o| o.m_kib() != kdf.m_kib() || o.t() != kdf.t());
            record_ok(
                c,
                &ctx,
                now,
                "mp_changed",
                json!({ "seq": seq, "kdf_changed": kdf_changed }),
                true,
                Some(Alert::MpChanged),
            )?;
            if kdf_changed {
                record_ok(
                    c,
                    &ctx,
                    now,
                    "kdf_changed",
                    json!({ "seq": seq, "m_kib": kdf.m_kib(), "t": kdf.t() }),
                    false,
                    Some(Alert::KdfChanged),
                )?;
            }
            Ok(heads_json(seq, m.hash()))
        })
        .await?;
    Ok(ApiJson(out).into_response())
}

/// `POST /v1/account/recovery-kit` (api.md §4.13, §8 row 25): session + AK + DO 0x06 + SU(kit_regen),
/// native. The manifest carries `recovery_gen + 1`; an open recovery is superseded.
pub async fn recovery_kit(
    State(state): State<AppState>,
    a: Authed<NativeOnly>,
    op: DeviceOp<RecoveryKitOp, Claimable<RecoveryKitBody>>,
) -> ApiResult<Response> {
    a.require_active()?;
    let DeviceOp { msg, body, .. } = op;
    let (body, action_id) = match body {
        Claimable::Start { auth_key } => {
            return claim::start(&state, &a.0, Kind::KitRegen, auth_key).await;
        }
        Claimable::Op { body, action_id } => (body, action_id),
    };
    let pol = state.config.policy.clone();
    let key = body.auth_key.into_auth_key();
    check_auth_key(&state, &a, &key).await?;
    drop(key);
    let rak = body.recovery_auth_key.into_recovery_auth_key();
    let new_hash = hash_new_secret(&state, move |rng| recovery_auth_hash(&rak, rng)).await?;
    let ctx = a.0.clone();
    let now = state.now();
    let (bundle_recovery, manifest) = (body.bundle_recovery.0, body.account_manifest.0);
    let out = state
        .db
        .write(move |c| {
            let claimed = claim::authorize(c, &ctx, &pol, Kind::KitRegen, action_id.as_ref(), &msg, now)?;
            if claimed.is_some() {
                crate::keyless::actions::supersede_after(c, &ctx.account_id, Kind::KitRegen, now, now)?;
            }
            refuse_if_restore_pending(c)?;
            let view = verify::load_view(c, &ctx.account_id)?;
            let outcome = verify::verify_account_next(&view, &manifest)?;
            let m = &outcome.head;
            require(m.body().kind == AccountManifestKind::Normal, "kind")?;
            let new_gen = recovery_gen_u32(view.account.recovery_gen)?
                .checked_add(1)
                .ok_or_else(ApiError::internal)?;
            check_fields(
                m.body(),
                &ExpectedFields {
                    kdf_params: &view.account.kdf_params,
                    recovery_gen: new_gen,
                    bundle_kek_hash: sha256(&view.account.bundle_kek),
                    bundle_recovery_hash: sha256(&bundle_recovery),
                    user_kem_pk: Some(&view.account.user_kem_pk),
                },
            )?;
            check_vault_entries(
                c,
                m.body(),
                view.head.body(),
                &unchanged_vaults(c, &view)?,
                &BTreeMap::new(),
                CheckpointRule::StoredOrUnchanged,
            )?;
            let seq = store_account_manifest(c, &ctx, m, now)?;
            c.execute(
                "UPDATE accounts SET recovery_auth_hash = ?2, bundle_recovery = ?3, recovery_gen = ?4,
                                     kit_generated_at = ?5
                 WHERE account_id = ?1",
                params![
                    &ctx.account_id.as_bytes()[..],
                    new_hash,
                    &bundle_recovery[..],
                    i64::from(new_gen),
                    now
                ],
            )?;
            crate::routes::recovery::supersede_open(c, &ctx.account_id, now)?;
            record_ok(
                c,
                &ctx,
                now,
                "kit_regenerated",
                json!({ "seq": seq, "recovery_gen": new_gen }),
                true,
                Some(Alert::KitRegenerated),
            )?;
            Ok(heads_json(seq, m.hash()))
        })
        .await?;
    Ok(ApiJson(out).into_response())
}

/// `POST /v1/account/policy` (api.md §4.15, §8 row 26): mp + AK + DO 0x07 + SU(policy), native.
///
/// Lowering `mp_max_age_s` also shortens the open `mp`/`unlock` sessions to the new limit (their
/// `absolute_expires_at` is `last_mp_login_at + mp_max_age_s`, api.md §4.7).
pub async fn policy(
    State(state): State<AppState>,
    a: Authed<NativeOnly>,
    op: DeviceOp<AccountPolicyOp, PolicyBody>,
) -> ApiResult<Response> {
    a.require_kind(&[SessionKind::Mp])?;
    a.require_active()?;
    let DeviceOp { msg, body, .. } = op;
    if crate::routes::keyless::is_keyless(&state, &a.0).await? {
        return keyless_policy(&state, &a.0, body).await;
    }
    if body.action_delay_s.is_some() {
        return Err(ApiError::bad_request().with_details(json!({ "field": "action_delay_s" })));
    }
    // Keyed accounts loosen with a `policy` step-up made for the record's `params_hash` (the
    // device-op target, which `check_and_consume` matches with the step-up's); the hash goes into
    // the evidence event so it proves that record only (IP-4, orchestrator decision 2026-11-25).
    let bound = body.params_hash.as_ref().map(|h| h.0);
    let max_age = body
        .mp_max_age_s
        .ok_or_else(|| ApiError::bad_request().with_details(json!({ "field": "mp_max_age_s" })))?;
    // install-policy §3.2 option 8: the per-account value must also be ≤ the server ceiling.
    if !MP_MAX_AGE_RANGE_S.contains(&max_age) || max_age > state.config.policy.mp_max_age_s {
        return Err(ApiError::bad_request().with_details(
            json!({ "field": "mp_max_age_s", "max": state.config.policy.mp_max_age_s }),
        ));
    }
    let key = body.auth_key.into_auth_key();
    check_auth_key(&state, &a, &key).await?;
    drop(key);
    let ctx = a.0.clone();
    let now = state.now();
    let event_id = crate::rng::random_array::<16>(state.rng.as_ref())?;
    let pol = state.config.policy.clone();
    let out = state
        .db
        .write(move |c| {
            // IP-9 review M1 (D94): the keyed path only while the account is still keyed.
            crate::keyless::require_mode_now(c, &ctx.account_id, &pol, false, now)?;
            // api.md §19.4: the `policy` step-up's assertion is the evidence a loosened signed
            // record cites (`loosened_by_action` = this event id, data-model §20.1). Recorded only
            // when a valid record is there; check_and_consume refuses otherwise.
            let policy_su = stepup::current(c, &ctx.session_id)?
                .is_some_and(|r| r.purpose == pvault_core::device::StepUpPurpose::Policy);
            let mut recorded = None;
            if policy_su {
                recorded = crate::db::evidence::record_from_session(
                    c,
                    event_id,
                    &ctx.account_id,
                    &ctx.session_id,
                    &ctx.device_id,
                    crate::db::evidence::EvidenceKind::PolicyStepUp,
                    pvault_core::device::StepUpPurpose::Policy.name(),
                    bound.as_ref().map(|h| &h[..]),
                    now,
                )?;
            }
            stepup::check_and_consume(c, &ctx.session_id, &msg, false, false, now)?;
            let old: i64 = c.query_row(
                "SELECT mp_max_age_s FROM accounts WHERE account_id = ?1",
                [&ctx.account_id.as_bytes()[..]],
                |r| r.get(0),
            )?;
            c.execute(
                "UPDATE accounts SET mp_max_age_s = ?2 WHERE account_id = ?1",
                params![&ctx.account_id.as_bytes()[..], max_age],
            )?;
            cap_mp_sessions(c, &ctx.account_id, max_age)?;
            record_ok(
                c,
                &ctx,
                now,
                "policy_changed",
                json!({ "mp_max_age_s": max_age, "previous": old }),
                true,
                None,
            )?;
            let mut out = json!({ "mp_max_age_s": max_age });
            if let Some(id) = recorded {
                out["event_id"] = json!(encode_b64url(&id));
            }
            Ok(out)
        })
        .await?;
    Ok(ApiJson(out).into_response())
}

/// Shortens the account's open `mp`/`unlock` sessions to `last_mp_login_at + max_age_s` (api.md
/// §4.7: lowering `mp_max_age_s` applies to open sessions too).
fn cap_mp_sessions(
    c: &rusqlite::Connection,
    account: &pvault_core::encoding::AccountId,
    max_age_s: i64,
) -> ApiResult<()> {
    c.execute(
        "UPDATE sessions SET absolute_expires_at = MIN(absolute_expires_at,
             (SELECT d.last_mp_login_at FROM devices d WHERE d.device_id = sessions.device_id) + ?2)
         WHERE account_id = ?1 AND kind IN ('mp', 'unlock') AND ended_at IS NULL
           AND (SELECT d.last_mp_login_at FROM devices d WHERE d.device_id = sessions.device_id) IS NOT NULL",
        params![&account.as_bytes()[..], max_age_s.saturating_mul(1000)],
    )?;
    Ok(())
}

/// Row 26 with `params_hash` (keyless; orchestrator decision 2026-11-25, owner to confirm): starts the
/// `policy` **claim** action that fixes the hash of the loosened signed `account_policy` record
/// (data-model §20.1). The action's `summary` carries `params_hash` (base64url) so other devices can
/// check the record's `loosened_by_action`. It is finished by the vault commit that writes the
/// `vault_settings` item with `action_id` + the same `params_hash` (`commit::vault_commit`).
async fn keyless_policy_claim(
    state: &AppState,
    ctx: &crate::auth::session::SessionCtx,
    mp_max_age_s: Option<i64>,
    action_delay_s: Option<i64>,
    params_hash: [u8; 32],
) -> ApiResult<Response> {
    if mp_max_age_s.is_some() || action_delay_s.is_some() {
        return Err(ApiError::bad_request().with_details(json!({ "reason": "params_hash_alone" })));
    }
    let (st, ctx, now) = (state.clone(), ctx.clone(), state.now());
    let action = state
        .db
        .write(move |c| {
            crate::keyless::require_approver(c, &ctx, now)?;
            let row = crate::keyless::actions::start(
                c,
                &ctx,
                &st.config.policy,
                st.rng.as_ref(),
                now,
                crate::keyless::actions::Start {
                    kind: Kind::Policy,
                    target: None,
                    params: json!({ "params_hash": encode_b64url(&params_hash) }),
                    claim: true,
                    peer: (&ctx.node.node_stable_id, &ctx.node.node_name),
                },
            )?;
            crate::routes::keyless::action_json(c, &row)
        })
        .await?;
    Ok(crate::routes::keyless::started(action))
}

/// The keyless form of row 26 (api.md §19.1, crypto §26.3.1): raising `action_delay_s` or lowering
/// `mp_max_age_s` applies at once (`200`); lowering the delay (`delay_lower`) or raising the MP age
/// (`policy`) starts a delayed action (`202`). One change that needs a delay per request. Both
/// forms need an approver device (attested, hardware key, not frozen; D105 (e)).
async fn keyless_policy(
    state: &AppState,
    ctx: &crate::auth::session::SessionCtx,
    body: PolicyBody,
) -> ApiResult<Response> {
    let key = body.auth_key.into_auth_key();
    check_auth_key(state, ctx, &key).await?;
    drop(key);
    if let Some(h) = body.params_hash {
        return keyless_policy_claim(state, ctx, body.mp_max_age_s, body.action_delay_s, h.0).await;
    }
    let p = state.config.policy.clone();
    if let Some(d) = body.action_delay_s
        && !(p.keyless_delay_min_s..=14 * 86_400).contains(&d)
    {
        return Err(ApiError::bad_request()
            .with_details(json!({ "field": "action_delay_s", "min": p.keyless_delay_min_s })));
    }
    if let Some(m) = body.mp_max_age_s
        && (!MP_MAX_AGE_RANGE_S.contains(&m) || m > p.mp_max_age_s)
    {
        return Err(ApiError::bad_request()
            .with_details(json!({ "field": "mp_max_age_s", "max": p.mp_max_age_s })));
    }
    if body.action_delay_s.is_none() && body.mp_max_age_s.is_none() {
        return Err(ApiError::bad_request());
    }
    let (st, ctx, now) = (state.clone(), ctx.clone(), state.now());
    let out = state
        .db
        .write(move |c| {
            // IP-9 review M1 (D94): the immediate keyless changes and the start only while the
            // account is still keyless in this transaction.
            crate::keyless::require_mode_now(c, &ctx.account_id, &st.config.policy, true, now)?;
            // D105 (e), audit run 2: the immediate (tightening) changes need an approver device
            // like every other keyless action. A sign-in-only or frozen device could otherwise
            // raise the delay to 14 days and so stretch the owner's revoke of that very device.
            crate::keyless::require_approver(c, &ctx, now)?;
            let (cur_delay, cur_age): (i64, i64) = (
                crate::keyless::delay_s(c, &ctx.account_id, &st.config.policy)?,
                c.query_row(
                    "SELECT mp_max_age_s FROM accounts WHERE account_id = ?1",
                    [&ctx.account_id.as_bytes()[..]],
                    |r| r.get(0),
                )?,
            );
            let mut starts = Vec::new();
            let mut applied = json!({});
            if let Some(d) = body.action_delay_s {
                if d >= cur_delay {
                    c.execute(
                        "UPDATE accounts SET action_delay_s = ?2 WHERE account_id = ?1",
                        params![&ctx.account_id.as_bytes()[..], d],
                    )?;
                    applied["action_delay_s"] = json!(d);
                } else {
                    starts.push((
                        Kind::DelayLower,
                        json!({ "action_delay_s": d, "previous": cur_delay }),
                    ));
                }
            }
            if let Some(m) = body.mp_max_age_s {
                if m <= cur_age {
                    c.execute(
                        "UPDATE accounts SET mp_max_age_s = ?2 WHERE account_id = ?1",
                        params![&ctx.account_id.as_bytes()[..], m],
                    )?;
                    // As on the keyed path (api.md §4.7; IP-9 review L2): open `mp`/`unlock`
                    // sessions end by the new limit.
                    cap_mp_sessions(c, &ctx.account_id, m)?;
                    applied["mp_max_age_s"] = json!(m);
                } else {
                    starts.push((
                        Kind::Policy,
                        json!({ "mp_max_age_s": m, "previous": cur_age }),
                    ));
                }
            }
            if starts.len() > 1 {
                return Err(ApiError::bad_request()
                    .with_details(json!({ "reason": "one_delayed_change_per_request" })));
            }
            record_ok(
                c,
                &ctx,
                now,
                "policy_changed",
                json!({ "applied": applied.clone(), "delayed": starts.len() }),
                true,
                None,
            )?;
            match starts.pop() {
                None => Ok(Ok(applied)),
                Some((kind, params)) => {
                    let row = crate::keyless::actions::start(
                        c,
                        &ctx,
                        &st.config.policy,
                        st.rng.as_ref(),
                        now,
                        crate::keyless::actions::Start {
                            kind,
                            target: None,
                            params,
                            claim: false,
                            peer: (&ctx.node.node_stable_id, &ctx.node.node_name),
                        },
                    )?;
                    Ok(Err(crate::routes::keyless::action_json(c, &row)?))
                }
            }
        })
        .await?;
    Ok(match out {
        Ok(v) => ApiJson(v).into_response(),
        Err(action) => crate::routes::keyless::started(action),
    })
}
