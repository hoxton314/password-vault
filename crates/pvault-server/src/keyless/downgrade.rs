//! Keyed → keyless (crypto §26.6): `DELETE /v1/security-keys/{last}` with a `key_remove` step-up made
//! by that same key. Allowed only when the server allows keyless accounts, the client build does, no
//! recovery is open, every enrolled native device has a hardware key with a verified attestation, and
//! the calling device has an approval key. Takes effect at once (the key proves the owner), sets the
//! server's default delay, and alerts at high priority.

use serde_json::json;

use crate::auth::session::SessionCtx;
use crate::db::devices;
use crate::error::{ApiError, ApiResult};
use crate::policy::ServerPolicyConfig;
use crate::routes::misc::push::{Alert, enqueue_alert_note};

/// The preconditions, in the transaction (`409 min_security_keys` / `client_policy` /
/// `recovery_pending` / `software_key_devices` / `approval_key_required`).
pub fn check(
    c: &rusqlite::Connection,
    ctx: &SessionCtx,
    policy: &ServerPolicyConfig,
    client_refuses: bool,
) -> ApiResult<()> {
    if !policy.keyless_allowed() {
        return Err(ApiError::min_security_keys());
    }
    if client_refuses {
        return Err(ApiError::client_policy());
    }
    crate::keyless::claim::refuse_if_recovery_open(c, &ctx.account_id)?;
    for d in devices::list(c, &ctx.account_id)? {
        if d.is_revoked() || !crate::keyless::is_native(d.platform) {
            continue;
        }
        let f = crate::keyless::facts(c, &d.device_id)?;
        if d.sign_alg != pvault_core::device::SignAlg::P256 || !f.attested {
            return Err(ApiError::software_key_devices()
                .with_details(json!({ "device_id": d.device_id.to_b64url() })));
        }
    }
    if crate::keyless::facts(c, &ctx.device_id)?
        .approval_pk
        .is_none()
    {
        return Err(ApiError::approval_key_required());
    }
    Ok(())
}

/// After the key is deleted: mode `keyless`, the default delay, the event the signed record cites,
/// the alert.
pub fn apply(
    c: &rusqlite::Connection,
    ctx: &SessionCtx,
    policy: &ServerPolicyConfig,
    event_id: &[u8; 16],
    now: i64,
) -> ApiResult<()> {
    let delay = policy.keyless_delay_default_s;
    crate::keyless::set_mode(
        c,
        &ctx.account_id,
        crate::keyless::Mode::Keyless,
        Some(delay),
    )?;
    crate::db::events::record(
        c,
        &ctx.account_id,
        now,
        pvault_core::policy::KEYLESS_DOWNGRADE_EVENT,
        &json!({
            "device_id": ctx.device_id.to_b64url(),
            "action_delay_s": delay,
            "event_id": pvault_core::encoding::encode_b64url(event_id),
        }),
    )?;
    crate::db::audit::record(
        c,
        now,
        &crate::db::audit::AuditEntry::new("keyless_downgrade", crate::db::audit::Outcome::Ok)
            .account(ctx.account_id)
            .device(ctx.device_id)
            .session(ctx.session_id)
            .node(&ctx.node)
            .detail(json!({ "action_delay_s": delay })),
    )?;
    let by = devices::get(c, &ctx.device_id)?.map(|d| d.name);
    let note = format!(
        "Security keys removed: the account is now keyless (delay {} h).",
        delay / 3600
    );
    enqueue_alert_note(
        c,
        now,
        Alert::KeylessDowngrade,
        by.as_deref(),
        Some(&ctx.node.node_name),
        Some(&note),
    )?;
    Ok(())
}
