//! Rows 66, 67, 69: a device's approval key, the keyless re-anchor, attesting existing keys.

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use pvault_core::client::Attestation;
use pvault_core::device::{ApprovalKeyMessage, OpTarget, SignAlg};
use pvault_core::encoding::{VaultId, encode_b64url};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::attest::{self, Subject};
use crate::auth::device_sig::{ApprovalKeyOp, AttestOp, DeviceOp, ReanchorOp};
use crate::auth::session::{Authed, SessionCtx};
use crate::db::actions::Kind;
use crate::db::devices;
use crate::db::sessions::SessionKind;
use crate::error::{ApiError, ApiResult};
use crate::http::encoding::{ApiJson, B64, WireKey32};
use crate::keyless::actions::{self, Start};
use crate::state::AppState;

/// Row 66 body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ApprovalKeyBody {
    approval_pk: B64<65>,
    approval_key_sig: B64<64>,
    approval_key_device_sig: B64<64>,
    auth_key: WireKey32,
    attestation: Option<Attestation>,
}

fn own_device(ctx: &SessionCtx, target: &OpTarget) -> ApiResult<()> {
    match target {
        OpTarget::Device(d) if *d == ctx.device_id => Ok(()),
        OpTarget::Device(_) => {
            Err(ApiError::forbidden().with_details(json!({ "reason": "own_device_only" })))
        }
        _ => Err(ApiError::bad_request()),
    }
}

/// Verifies the `approval-key` message (crypto §26.5): both the new key (proof of possession) and the
/// device's stored key sign it, over the request's `op` challenge.
fn check_approval_key_message(
    ctx: &SessionCtx,
    challenge: &[u8; 32],
    pk: &[u8; 65],
    sig: &[u8; 64],
    dsig: &[u8; 64],
) -> ApiResult<()> {
    let apk = pvault_core::device::P256PublicKey::from_sec1_uncompressed(pk)
        .map_err(|_| ApiError::bad_request().with_details(json!({ "field": "approval_pk" })))?;
    let m = ApprovalKeyMessage::new(
        apk,
        *challenge,
        ctx.account_id,
        ctx.device_id,
        ctx.public_key()?,
    );
    m.verify(sig).map_err(|_| ApiError::signature_invalid())?;
    m.verify_device(dsig)
        .map_err(|_| ApiError::signature_invalid())?;
    Ok(())
}

/// Row 66: `POST /v1/devices/{id}/approval-key` (own device): keyed accounts after an `approval_key`
/// step-up for this device (`200`, the device); keyless accounts start the delayed `approval_key`
/// action (`202`), which requires attestation of the new key (crypto §26.11).
pub(super) async fn approval_key(
    State(state): State<AppState>,
    a: Authed,
    op: DeviceOp<ApprovalKeyOp, ApprovalKeyBody>,
) -> ApiResult<Response> {
    a.require_kind(&[SessionKind::Mp])?;
    let ctx = a.0.clone();
    if ctx.role != crate::http::role::Role::Native {
        return Err(ApiError::native_app_required(ctx.role.as_str()));
    }
    // An approval key needs a hardware-declared device key on keyed accounts too, as enrolment
    // (D93, api.md §19.3 row 71 notes; IP-9 review L3).
    if ctx.sign_alg != SignAlg::P256 {
        return Err(ApiError::hardware_key_required());
    }
    own_device(&ctx, op.msg.target())?;
    let b = op.body;
    check_approval_key_message(
        &ctx,
        op.msg.challenge(),
        &b.approval_pk.0,
        &b.approval_key_sig.0,
        &b.approval_key_device_sig.0,
    )?;
    let key = b.auth_key.into_auth_key();
    crate::routes::sync::account::check_auth_key(&state, &ctx, &key).await?;
    drop(key);
    let keyless = super::is_keyless(&state, &ctx).await?;
    let prepared = match &b.attestation {
        Some(ev) => Some(attest::prepare(&state, ctx.platform, ev).await?),
        None if keyless => return Err(ApiError::attestation_required()),
        None => None,
    };
    let now = state.now();
    let st = state.clone();
    let msg = op.msg.clone();
    let pk = b.approval_pk.0;
    let challenge = *op.msg.challenge();
    let out = state
        .db
        .write(move |c| {
            // IP-9 review M1 (D94): the mode chosen above (it decided whether evidence is required)
            // must still be the account's mode in this transaction.
            crate::keyless::require_mode_now(c, &ctx.account_id, &st.config.policy, keyless, now)?;
            // The request registers only the approval key: an attested device's key isn't
            // re-attested (its chain carries its own registration's challenge, never this one);
            // a device that isn't attested yet must prove its key with this challenge (D92 Q-A,
            // which an Android key can't: it becomes attested by rotating through row 69 first).
            let attested = crate::keyless::facts(c, &ctx.device_id)?.attested;
            let rec = match (&b.attestation, &prepared) {
                (Some(ev), Some(p)) => Some(attest::finish(
                    c,
                    &st,
                    ev,
                    p,
                    &Subject {
                        account_id: ctx.account_id,
                        device_id: ctx.device_id,
                        platform: ctx.platform,
                        challenge,
                        sign_challenge: (!attested).then_some(challenge),
                        tpm_context: None,
                        sign_pk: &ctx.sign_pk,
                        approval_pk: Some(&pk),
                    },
                    now,
                )?),
                _ => None,
            };
            if keyless {
                crate::keyless::require_approver(c, &ctx, now)?;
                // D100 F5 (api §19.2): every device-targeted summary names its device as
                // `target_name`, as revoke's does.
                let name = devices::get(c, &ctx.device_id)?
                    .ok_or_else(ApiError::internal)?
                    .name;
                let mut params = json!({ "approval_pk": encode_b64url(&pk), "target_name": name });
                if let Some(r) = &rec {
                    params["attestation_format"] = json!(r.format);
                    params["attestation_record"] = r.to_json();
                }
                let row = actions::start(
                    c,
                    &ctx,
                    &st.config.policy,
                    st.rng.as_ref(),
                    now,
                    Start {
                        kind: Kind::ApprovalKey,
                        target: Some(ctx.device_id.as_bytes().to_vec()),
                        params,
                        claim: false,
                        peer: (&ctx.node.node_stable_id, &ctx.node.node_name),
                    },
                )?;
                return Ok(Err(super::action_json(c, &row)?));
            }
            crate::auth::stepup::check_and_consume(c, &ctx.session_id, &msg, false, false, now)?;
            crate::keyless::set_approval_key(c, &ctx.device_id, &pk)?;
            if let Some(r) = &rec {
                crate::keyless::set_attested(c, &ctx.device_id, r, now)?;
            }
            let d = devices::get(c, &ctx.device_id)?.ok_or_else(ApiError::internal)?;
            Ok(Ok(crate::routes::auth::devices::device_json_ext(
                c,
                &d,
                &ctx.device_id,
            )?))
        })
        .await?;
    Ok(match out {
        Ok(device) => ApiJson(device).into_response(),
        Err(action) => super::started(action),
    })
}

/// Row 69 body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AttestBody {
    auth_key: WireKey32,
    attestation: Attestation,
    /// Android (D92 Q-A): a fresh `DeviceSignKP` made with this request's challenge replaces the
    /// current one (the D74 swap; the current key's device-op signature is the handover).
    #[serde(default)]
    device_key: Option<NewDeviceKey>,
}

/// Row 69 `device_key`: as the body of row 59 (api.md §4.10a).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewDeviceKey {
    sign_alg: u8,
    sign_pk: crate::http::encoding::B64Bytes,
    key_sig: crate::http::encoding::B64Bytes,
}

/// Row 69: `POST /v1/devices/{own id}/attest`: adds platform evidence for the device's current keys
/// (no step-up, no delay); turns a sign-in-only device into an approver (D84). With `device_key`
/// (Android only, a device not attested yet; D92 Q-A) the evidence is for that new key, made with
/// this request's challenge, and the device's key is swapped as row 59 does; its approval key, bound
/// to the old key and attested with no chain of this challenge, is dropped (register a fresh one
/// with row 66).
pub(super) async fn attest(
    State(state): State<AppState>,
    a: Authed,
    op: DeviceOp<AttestOp, AttestBody>,
) -> ApiResult<ApiJson<Value>> {
    a.require_kind(&[SessionKind::Mp])?;
    let ctx = a.0.clone();
    if ctx.role != crate::http::role::Role::Native {
        return Err(ApiError::native_app_required(ctx.role.as_str()));
    }
    if ctx.sign_alg != SignAlg::P256 {
        return Err(ApiError::hardware_key_required());
    }
    own_device(&ctx, op.msg.target())?;
    let key = op.body.auth_key.into_auth_key();
    crate::routes::sync::account::check_auth_key(&state, &ctx, &key).await?;
    drop(key);
    let ev = op.body.attestation;
    let new_key = op.body.device_key;
    let new_alg = match &new_key {
        Some(_) if ctx.platform != crate::http::role::Platform::Android => {
            return Err(ApiError::bad_request()
                .with_details(json!({ "field": "device_key", "reason": "platform" })));
        }
        Some(k) => Some(
            SignAlg::from_code(k.sign_alg)
                .ok()
                .filter(|a| *a == SignAlg::P256)
                .ok_or_else(|| {
                    ApiError::bad_request().with_details(json!({ "field": "sign_alg" }))
                })?,
        ),
        None => None,
    };
    let prepared = attest::prepare(&state, ctx.platform, &ev).await?;
    let now = state.now();
    let st = state.clone();
    let challenge = *op.msg.challenge();
    let out = state
        .db
        .write(move |c| {
            // A device under a senior device's open revoke starts and finishes nothing, so it can't
            // be attested nor swap its key away (crypto §26.3.2 "Freezing a device under
            // revocation"; IP-6 review L1 and round 4).
            if crate::keyless::frozen(c, &ctx.account_id, &ctx.device_id, now)? {
                return Err(ApiError::device_under_revocation());
            }
            let facts = crate::keyless::facts(c, &ctx.device_id)?;
            let rotate = match (&new_key, new_alg) {
                (Some(k), Some(alg)) => {
                    if facts.attested {
                        return Err(ApiError::bad_request()
                            .with_details(json!({ "field": "device_key", "reason": "already_attested" })));
                    }
                    let d = devices::get_for_account(c, &ctx.account_id, &ctx.device_id)?
                        .ok_or_else(ApiError::not_found)?;
                    // The key the device-op signature was checked with must still be the
                    // registered one.
                    if d.sign_alg != ctx.sign_alg || d.sign_pk != ctx.sign_pk {
                        return Err(ApiError::signature_invalid());
                    }
                    crate::routes::auth::devices::check_new_key(
                        c, &ctx, &d, alg, &k.sign_pk.0, &k.key_sig.0, &challenge,
                    )?;
                    Some((d, alg, k.sign_pk.0.clone()))
                }
                _ => None,
            };
            // IP-9 review L8 (D94): on a keyed account the swap needs the `device_key` step-up for
            // this device, as row 59 does (the account's security key vouches for the new key). The
            // step-up is checked against a row-59 device op of this device (the purpose and target
            // the core requires for a key swap); keyless accounts swap with `AuthKey` as before.
            if rotate.is_some()
                && !crate::keyless::actions::keyless_now(c, &ctx.account_id, &st.config.policy, now)?
            {
                let swap_op = pvault_core::device::DeviceOpMessage::new(
                    ctx.sign_alg,
                    pvault_core::device::OpCode::DeviceKey,
                    challenge,
                    ctx.account_id,
                    ctx.device_id,
                    OpTarget::Device(ctx.device_id),
                    b"{}",
                )
                .map_err(|_| ApiError::internal())?;
                crate::auth::stepup::check_and_consume(c, &ctx.session_id, &swap_op, false, false, now)?;
            }
            let sign_pk = rotate.as_ref().map_or(&ctx.sign_pk[..], |(_, _, pk)| &pk[..]);
            let rec = attest::finish(
                c,
                &st,
                &ev,
                &prepared,
                &Subject {
                    account_id: ctx.account_id,
                    device_id: ctx.device_id,
                    platform: ctx.platform,
                    challenge,
                    sign_challenge: Some(challenge),
                    tpm_context: None,
                    sign_pk,
                    approval_pk: if rotate.is_some() {
                        None
                    } else {
                        facts.approval_pk.as_deref()
                    },
                },
                now,
            )?;
            if let Some((d, alg, pk)) = &rotate {
                crate::routes::auth::devices::swap_key(
                    c,
                    now,
                    &ctx,
                    d,
                    *alg,
                    pk,
                    "key replaced by an attested key",
                )?;
                crate::keyless::clear_approval_key(c, &ctx.device_id)?;
            }
            crate::keyless::set_attested(c, &ctx.device_id, &rec, now)?;
            crate::db::audit::record(
                c,
                now,
                &crate::db::audit::AuditEntry::new("device_attested", crate::db::audit::Outcome::Ok)
                    .account(ctx.account_id)
                    .device(ctx.device_id)
                    .session(ctx.session_id)
                    .node(&ctx.node)
                    .detail(json!({ "format": rec.format, "revocation": rec.revocation, "ek_allowlisted": rec.ek_allowlisted })),
            )?;
            let d = devices::get(c, &ctx.device_id)?.ok_or_else(ApiError::internal)?;
            crate::routes::auth::devices::device_json_ext(c, &d, &ctx.device_id)
        })
        .await?;
    Ok(ApiJson(out))
}

/// Row 67 body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReanchorBody {
    auth_key: WireKey32,
    vault_id: VaultId,
    action_id: Option<B64<16>>,
}

/// Row 67: `POST /v1/account/reanchor` (keyless only): without `action_id` it starts the `reanchor`
/// claim action (`202`); with the `ready` action of this device it records the re-anchor for that
/// vault (`200`), as the keyed `reanchor` step-up does (api.md §5.2).
pub(super) async fn reanchor(
    State(state): State<AppState>,
    a: Authed,
    op: DeviceOp<ReanchorOp, ReanchorBody>,
) -> ApiResult<Response> {
    a.require_kind(&[SessionKind::Mp])?;
    let ctx = a.0.clone();
    let key = op.body.auth_key.into_auth_key();
    crate::routes::sync::account::check_auth_key(&state, &ctx, &key).await?;
    drop(key);
    if !super::is_keyless(&state, &ctx).await? {
        return Err(ApiError::forbidden()
            .with_details(json!({ "reason": "keyed_account", "use": "stepup" })));
    }
    let vault = op.body.vault_id;
    let action = op.body.action_id.map(|b| b.0);
    let now = state.now();
    let st = state.clone();
    let out = state
        .db
        .write(move |c| {
            crate::keyless::require_approver(c, &ctx, now)?;
            match action {
                None => {
                    let row = actions::start(
                        c,
                        &ctx,
                        &st.config.policy,
                        st.rng.as_ref(),
                        now,
                        Start {
                            kind: Kind::Reanchor,
                            target: Some(vault.as_bytes().to_vec()),
                            params: json!({ "vault_id": vault.to_b64url() }),
                            claim: true,
                            peer: (&ctx.node.node_stable_id, &ctx.node.node_name),
                        },
                    )?;
                    Ok(Err(super::action_json(c, &row)?))
                }
                Some(id) => {
                    let row = actions::claim(c, &ctx, &st.config.policy, Kind::Reanchor, &id, now)?;
                    if row.target.as_deref() != Some(&vault.as_bytes()[..]) {
                        return Err(ApiError::bad_request()
                            .with_details(json!({ "reason": "action_target" })));
                    }
                    // api.md §19.3 row 67: the re-anchor is recorded for that vault, as the keyed
                    // `reanchor` step-up is the client's gate (§5.2); the client then re-anchors and
                    // posts its `reanchor` client event.
                    let d =
                        json!({ "vault_id": vault.to_b64url(), "action_id": encode_b64url(&id) });
                    crate::db::events::record(c, &ctx.account_id, now, "reanchor_granted", &d)?;
                    crate::db::audit::record(
                        c,
                        now,
                        &crate::db::audit::AuditEntry::new(
                            "reanchor_granted",
                            crate::db::audit::Outcome::Ok,
                        )
                        .account(ctx.account_id)
                        .device(ctx.device_id)
                        .session(ctx.session_id)
                        .node(&ctx.node)
                        .detail(d),
                    )?;
                    Ok(Ok(
                        json!({ "vault_id": vault.to_b64url(), "reanchor": true }),
                    ))
                }
            }
        })
        .await?;
    Ok(match out {
        Ok(v) => ApiJson(v).into_response(),
        Err(action) => super::started(action),
    })
}
