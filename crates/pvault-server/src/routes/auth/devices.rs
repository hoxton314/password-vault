//! `GET /v1/devices` (row 16), `PATCH /v1/devices/{id}` (row 17), `POST /v1/devices/{id}/revoke`
//! (row 18) (api.md §4.10, §4.16, D38, D42, D54).

use axum::extract::{FromRequest, Request, State};
use axum::response::IntoResponse;
use http::StatusCode;
use pvault_core::encoding::DeviceId;
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value, json};

use pvault_core::device::{DeviceKeyChangeMessage, DevicePublicKey, SignAlg};

use crate::auth::device_sig::{DeviceKeyOp, DeviceOp, OpBody, RevokeDeviceOp};
use crate::auth::session::Authed;
use crate::auth::stepup::check_and_consume;
use crate::db::accounts::AccountState;
use crate::db::audit::{self, AuditEntry, Outcome};
use crate::db::devices::{self, DeviceRow, RevokeReason};
use crate::db::sessions::SessionKind;
use crate::db::sessions::{self, EndReason};
use crate::db::{ceremonies, events};
use crate::error::{ApiError, ApiResult};
use crate::http::encoding::{ApiJson, ApiPath, B64Bytes, parse_json};
use crate::http::role::Platform;
use crate::http::role::{NativeOnly, Role};
use crate::routes::misc::push::{self as alerts, Alert, enqueue_alert_note};
use crate::routes::signup_webauthn::wire::{field_error, fingerprint_text};
use crate::state::AppState;

/// Longest device name (characters). The spec sets none; names appear in alerts and the device list.
pub const DEVICE_NAME_MAX_CHARS: usize = 64;
/// Longest optional revoke reason (characters), kept in the audit row only.
pub const REVOKE_REASON_MAX_CHARS: usize = 64;

fn device_json(d: &DeviceRow, current: &DeviceId) -> Value {
    json!({
        "device_id": d.device_id.to_b64url(),
        "name": d.name,
        "platform": d.platform.as_str(),
        "enrolled_at": d.enrolled_at,
        "last_seen_at": d.last_seen_at,
        "last_seen_node": d.last_seen_node,
        "last_mp_login_at": d.last_mp_login_at,
        "quick_unlock": d.quick_unlock,
        "revoked_at": d.revoked_at,
        "revoke_reason": d.revoke_reason.map(RevokeReason::as_str),
        "current": d.device_id == *current,
        // D74 (additive): what kind of key the device has (1 software Ed25519, 2 hardware P-256).
        "sign_alg": d.sign_alg.code(),
        "key_fingerprint": fingerprint_text(&d.sign_pk),
    })
}

/// `device_json` plus the keyless facts (data-model §20.1, crypto §26.11): `attested`,
/// `attestation_format`, `attestation_revocation` (`checked` / `unchecked`, D87), `ek_allowlisted`,
/// `approval_key` (whether the device has an approval key) and, when it has one,
/// `approval_pk_sha256` (SHA-256 of the registered 65-byte public key, base64url; D99), so a device
/// can tell whether its stored approval key is the registered one (crypto §26.5.1).
pub fn device_json_ext(c: &Connection, d: &DeviceRow, current: &DeviceId) -> ApiResult<Value> {
    use sha2::{Digest, Sha256};
    let f = crate::keyless::facts(c, &d.device_id)?;
    let mut v = device_json(d, current);
    v["attested"] = json!(f.attested);
    v["attestation_format"] = json!(f.attestation_format);
    v["attestation_revocation"] = json!(f.attestation_revocation);
    v["ek_allowlisted"] = json!(f.ek_allowlisted);
    v["approval_key"] = json!(f.approval_pk.is_some());
    if let Some(pk) = &f.approval_pk {
        v["approval_pk_sha256"] = json!(pvault_core::encoding::encode_b64url(&Sha256::digest(pk)));
    }
    Ok(v)
}

/// `GET /v1/devices` (native apps only) → the account's devices, oldest first, as a JSON array.
pub(super) async fn list(
    State(s): State<AppState>,
    a: Authed<NativeOnly>,
) -> ApiResult<ApiJson<Value>> {
    let (account, current) = (a.account_id, a.device_id);
    let rows = s.db.read(move |c| devices::list(c, &account)).await?;
    Ok(ApiJson(Value::Array(
        rows.iter().map(|d| device_json(d, &current)).collect(),
    )))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RenameReq {
    name: String,
}

/// A device name: trimmed, 1–[`DEVICE_NAME_MAX_CHARS`] characters, no control characters.
fn clean_name(raw: &str) -> Option<String> {
    let t = raw.trim();
    let n = t.chars().count();
    ((1..=DEVICE_NAME_MAX_CHARS).contains(&n) && !t.chars().any(char::is_control))
        .then(|| t.to_owned())
}

/// `PATCH /v1/devices/{id} {name}` (native apps only) → the device. Any device of the account,
/// revoked ones included (the list keeps showing them). Audit `device_renamed`.
pub(super) async fn rename(
    State(s): State<AppState>,
    a: Authed<NativeOnly>,
    ApiPath(id): ApiPath<DeviceId>,
    ApiJson(b): ApiJson<RenameReq>,
) -> ApiResult<ApiJson<Value>> {
    let name = clean_name(&b.name).ok_or_else(ApiError::bad_request)?;
    let now = s.now();
    let ctx = a.0.clone();
    let row =
        s.db.write(move |c| {
            let n = c.execute(
                "UPDATE devices SET name = ?3 WHERE device_id = ?1 AND account_id = ?2",
                rusqlite::params![&id.as_bytes()[..], &ctx.account_id.as_bytes()[..], name],
            )?;
            if n != 1 {
                return Err(ApiError::not_found());
            }
            audit::record(
                c,
                now,
                &AuditEntry::new("device_renamed", Outcome::Ok)
                    .account(ctx.account_id)
                    .device(ctx.device_id)
                    .session(ctx.session_id)
                    .node(&ctx.node)
                    .detail(json!({ "target_device_id": id.to_b64url() })),
            )?;
            devices::get_for_account(c, &ctx.account_id, &id)?.ok_or_else(ApiError::internal)
        })
        .await?;
    Ok(ApiJson(device_json(&row, &a.device_id)))
}

/// Body of `devices/{id}/revoke`: empty, `{}` or `{"reason": "…"}` (a short free-text note for the
/// audit log). Parsed from the exact bytes the device-op signature covers.
#[derive(Debug, Default)]
pub(super) struct RevokeBody {
    reason: Option<String>,
    /// Keyless accounts (api.md §19.1 row 18): `AuthKey` added to the body.
    auth_key: Option<crate::http::encoding::WireKey32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeJson {
    reason: Option<String>,
    auth_key: Option<crate::http::encoding::WireKey32>,
}

impl OpBody for RevokeBody {
    fn parse_body(bytes: &[u8]) -> ApiResult<Self> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        let j: RevokeJson = parse_json(bytes)?;
        if let Some(r) = &j.reason
            && (r.chars().count() > REVOKE_REASON_MAX_CHARS || r.chars().any(char::is_control))
        {
            return Err(ApiError::bad_request());
        }
        Ok(Self {
            reason: j.reason,
            auth_key: j.auth_key,
        })
    }
}

/// What a revocation changed (for the response path only).
fn revoke_in_tx(
    c: &Connection,
    now: i64,
    ctx: &crate::auth::session::SessionCtx,
    op: &DeviceOp<RevokeDeviceOp, RevokeBody>,
    target: DeviceId,
) -> ApiResult<()> {
    let Some(d) = devices::get_for_account(c, &ctx.account_id, &target)? else {
        return Err(ApiError::not_found());
    };
    // Own device: no step-up (sign-out, crypto §8.2). Another device: SU(revoke) for exactly this
    // target, made by this session, consumed here (the core decides which applies).
    check_and_consume(c, &ctx.session_id, &op.msg, false, false, now)?;
    if d.is_revoked() {
        return Ok(());
    }
    let own = target == ctx.device_id;
    let reason = if own {
        RevokeReason::SelfRevoke
    } else {
        RevokeReason::User
    };
    devices::revoke(c, &target, now, Some(&ctx.device_id), reason)?;
    sessions::end_for_device(c, &target, now, EndReason::Revoked)?;
    crate::keyless::actions::supersede_started_by(c, &ctx.account_id, &target, now)?;
    ceremonies::delete_for_device(c, &target)?;
    events::record(
        c,
        &ctx.account_id,
        now,
        "device_revoked",
        &json!({
            "device_id": target.to_b64url(),
            "name": d.name,
            "platform": d.platform.as_str(),
            "reason": reason.as_str(),
            "by_device_id": ctx.device_id.to_b64url(),
        }),
    )?;
    audit::record(
        c,
        now,
        &AuditEntry::new("device_revoked", Outcome::Ok)
            .account(ctx.account_id)
            .device(ctx.device_id)
            .session(ctx.session_id)
            .node(&ctx.node)
            .detail(json!({
                "target_device_id": target.to_b64url(),
                "reason": reason.as_str(),
                "note": op.body.reason,
            })),
    )?;
    let note = format!(
        "{} {} ({}).",
        if own { "Signed out:" } else { "Removed:" },
        alerts::clean_name(&d.name),
        d.platform.as_str()
    );
    let by = devices::get(c, &ctx.device_id)?.map(|r| r.name);
    enqueue_alert_note(
        c,
        now,
        Alert::DeviceRevoked,
        by.as_deref(),
        Some(&ctx.node.node_name),
        Some(&note),
    )?;
    Ok(())
}

/// `POST /v1/devices/{id}/revoke {reason?}` → 204 (session + device-op `0x01`, `target` = `{id}`).
///
/// Order: session → client role (another device: native apps only, `403 native_app_required`; its own
/// device: every role, §4.16) → device-op signature (challenge `op`, target from the path) → in one
/// transaction: the target is a device of this account (`404`), the step-up (`revoke` for another
/// device, none for its own), then `revoked_at`, every session of that device ended (`revoked`), its
/// ceremonies dropped, account event `device_revoked`, audit, Pushover. Revoking an already revoked
/// device is a no-op 204. The idempotency key is required (§1.6, device-op endpoint).
pub(super) async fn revoke(
    State(s): State<AppState>,
    a: Authed,
    ApiPath(target): ApiPath<DeviceId>,
    req: Request,
) -> ApiResult<axum::response::Response> {
    // needs_security_keys (api.md §4.7, orchestrator decision 2026-11-13): only the D54 self-revoke
    // (no step-up) gets through; revoking another device needs a step-up nobody can make.
    if target != a.device_id && a.account_state == AccountState::NeedsSecurityKeys {
        return Err(ApiError::forbidden().with_details(json!({ "reason": "needs_security_keys" })));
    }
    if target != a.device_id && a.role != Role::Native {
        return Err(ApiError::native_app_required(a.role.as_str()));
    }
    let mut op = DeviceOp::<RevokeDeviceOp, RevokeBody>::from_request(req, &s).await?;
    let now = s.now();
    let ctx = a.0.clone();
    // Keyless (api.md §19.1 row 18, crypto §26.3): revoking another device is a delayed action
    // started with `AuthKey`; it is applied by the server at `not_before` unless cancelled.
    if target != a.device_id && crate::routes::keyless::is_keyless(&s, &ctx).await? {
        let key = op
            .body
            .auth_key
            .take()
            .ok_or_else(ApiError::approval_required)?
            .into_auth_key();
        crate::routes::sync::account::check_auth_key(&s, &ctx, &key).await?;
        drop(key);
        let st = s.clone();
        let action =
            s.db.write(move |c| {
                crate::keyless::require_approver(c, &ctx, now)?;
                let d = devices::get_for_account(c, &ctx.account_id, &target)?
                    .ok_or_else(ApiError::not_found)?;
                if d.is_revoked() {
                    return Err(ApiError::not_found());
                }
                let row = crate::keyless::actions::start(
                    c,
                    &ctx,
                    &st.config.policy,
                    st.rng.as_ref(),
                    now,
                    crate::keyless::actions::Start {
                        kind: crate::db::actions::Kind::Revoke,
                        target: Some(target.as_bytes().to_vec()),
                        params: json!({
                            "device_id": target.to_b64url(),
                            "target_name": d.name,
                            "platform": d.platform.as_str(),
                        }),
                        claim: false,
                        peer: (&ctx.node.node_stable_id, &ctx.node.node_name),
                    },
                )?;
                crate::routes::keyless::action_json(c, &row)
            })
            .await?;
        return Ok(crate::routes::keyless::started(action));
    }
    let pol = s.config.policy.clone();
    s.db.write(move |c| {
        // IP-9 review M1 (D94): revoking another device instantly is the keyed path; an account
        // that turned keyless since the check above starts the delayed action instead.
        if target != ctx.device_id {
            crate::keyless::require_mode_now(c, &ctx.account_id, &pol, false, now)?;
        }
        revoke_in_tx(c, now, &ctx, &op, target)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// --- D74: in-place device key upgrade (api.md §4.10a, crypto.md §25) --------------------------------

/// Body of `devices/{id}/key`: the new key and its proof of possession.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KeyBody {
    sign_alg: u8,
    sign_pk: B64Bytes,
    key_sig: B64Bytes,
}

fn change_key_in_tx(
    c: &Connection,
    now: i64,
    ctx: &crate::auth::session::SessionCtx,
    op: &DeviceOp<DeviceKeyOp, KeyBody>,
) -> ApiResult<DeviceRow> {
    let me = ctx.device_id;
    let d = devices::get_for_account(c, &ctx.account_id, &me)?.ok_or_else(ApiError::not_found)?;
    // The key the device-op signature was checked with must still be the registered one (another
    // request could have swapped it since the session was read).
    if d.sign_alg != ctx.sign_alg || d.sign_pk != ctx.sign_pk {
        return Err(ApiError::signature_invalid());
    }
    check_and_consume(c, &ctx.session_id, &op.msg, false, false, now)?;
    // Only a software key moves to a hardware key, on the platforms with a TPM path (OPEN-D74-3).
    if d.sign_alg != SignAlg::Ed25519 {
        return Err(field_error("sign_alg").with_details(json!({
            "field": "sign_alg",
            "reason": "already_hardware_key",
        })));
    }
    if !matches!(d.platform, Platform::Linux | Platform::Windows) {
        return Err(ApiError::forbidden().with_details(json!({ "reason": "platform" })));
    }
    let new_alg = SignAlg::from_code(op.body.sign_alg).map_err(|_| field_error("sign_alg"))?;
    if new_alg != SignAlg::P256 {
        return Err(field_error("sign_alg"));
    }
    check_new_key(
        c,
        ctx,
        &d,
        new_alg,
        &op.body.sign_pk.0,
        &op.body.key_sig.0,
        op.msg.challenge(),
    )?;
    swap_key(
        c,
        now,
        ctx,
        &d,
        new_alg,
        &op.body.sign_pk.0,
        "software key → TPM key",
    )?;
    devices::get(c, &me)?.ok_or_else(ApiError::internal)
}

/// The new key of a swap (crypto §25): it parses, isn't any device's key, and signed the
/// `device-key-change` message over the request's challenge (`key_sig`); the device-op signature by
/// the current key over the same body is the handover.
pub(crate) fn check_new_key(
    c: &Connection,
    ctx: &crate::auth::session::SessionCtx,
    d: &DeviceRow,
    new_alg: SignAlg,
    new_pk: &[u8],
    key_sig: &[u8],
    challenge: &[u8; 32],
) -> ApiResult<()> {
    let new_key =
        DevicePublicKey::from_bytes(new_alg, new_pk).map_err(|_| field_error("sign_pk"))?;
    if devices::key_in_use(c, new_pk)? {
        return Err(field_error("sign_pk"));
    }
    let old_key = DevicePublicKey::from_bytes(d.sign_alg, &d.sign_pk).map_err(|_| {
        tracing::error!("stored device key does not parse");
        ApiError::internal()
    })?;
    DeviceKeyChangeMessage::new(new_key, *challenge, ctx.account_id, d.device_id, old_key)
        .verify(key_sig)
        .map_err(|_| ApiError::signature_invalid())
}

/// The swap itself (api.md §4.10a): the new key, every other session of the device ended, its
/// ceremonies dropped, account event, audit, Pushover (`what`: "software key → TPM key", …).
pub(crate) fn swap_key(
    c: &Connection,
    now: i64,
    ctx: &crate::auth::session::SessionCtx,
    d: &DeviceRow,
    new_alg: SignAlg,
    new_pk: &[u8],
    what: &str,
) -> ApiResult<()> {
    let me = d.device_id;
    devices::replace_key(c, &me, d.platform, new_alg, new_pk)?;
    // Every other session of the device was opened with the old key (OPEN-D74-4). `logout`: the
    // existing end reason closest to it (choice in the handoff: a new one would need a rebuild of
    // the `sessions` table). This session goes on and refreshes with the new key.
    sessions::end_for_device_except(c, &me, &ctx.session_id, now, EndReason::Logout)?;
    ceremonies::delete_for_device(c, &me)?;
    let (old_fpr, new_fpr) = (fingerprint_text(&d.sign_pk), fingerprint_text(new_pk));
    events::record(
        c,
        &ctx.account_id,
        now,
        "device_key_changed",
        &json!({
            "device_id": me.to_b64url(),
            "name": d.name,
            "platform": d.platform.as_str(),
            "sign_alg": new_alg.code(),
            "fingerprint": new_fpr,
        }),
    )?;
    audit::record(
        c,
        now,
        &AuditEntry::new("device_key_changed", Outcome::Ok)
            .account(ctx.account_id)
            .device(me)
            .session(ctx.session_id)
            .node(&ctx.node)
            .detail(json!({
                "old_sign_alg": d.sign_alg.code(),
                "new_sign_alg": new_alg.code(),
                "old_fingerprint": old_fpr,
                "new_fingerprint": new_fpr,
            })),
    )?;
    let note = format!(
        "{} ({}): {what}. New key {new_fpr}.",
        alerts::clean_name(&d.name),
        d.platform.as_str()
    );
    enqueue_alert_note(
        c,
        now,
        Alert::DeviceKeyChanged,
        Some(&d.name),
        Some(&ctx.node.node_name),
        Some(&note),
    )?;
    Ok(())
}

/// `POST /v1/devices/{id}/key {sign_alg, sign_pk, key_sig}` → the device (api.md §4.10a, D74).
///
/// Order: session → role native → `id` is the caller's own device (`403`) → `mp` session (`403`,
/// `session_kind`) → device-op `0x0B` signature by the current key → one transaction: the key is
/// still the registered one, the `device_key` step-up for this device (core `check_and_consume`),
/// the swap rules (Ed25519 → P-256 only, linux/windows; `400` with `details.field`), the new key's
/// `device-key-change` signature over the same challenge (`signature_invalid`), then the swap,
/// every other session of the device ended, its ceremonies dropped, account event, audit, Pushover.
/// The idempotency key is required (§1.6): a resent request gets the stored answer.
pub(super) async fn change_key(
    State(s): State<AppState>,
    a: Authed<NativeOnly>,
    ApiPath(id): ApiPath<DeviceId>,
    req: Request,
) -> ApiResult<ApiJson<Value>> {
    if id != a.device_id {
        return Err(ApiError::forbidden());
    }
    a.require_kind(&[SessionKind::Mp])?;
    let op = DeviceOp::<DeviceKeyOp, KeyBody>::from_request(req, &s).await?;
    let now = s.now();
    let ctx = a.0.clone();
    let row =
        s.db.write(move |c| change_key_in_tx(c, now, &ctx, &op))
            .await?;
    Ok(ApiJson(device_json(&row, &a.device_id)))
}
