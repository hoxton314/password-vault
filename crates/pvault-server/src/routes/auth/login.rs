//! `POST /v1/auth/login` (row 8, api.md §4.3) and `POST /v1/auth/unlock` (row 9, §4.6, D6/D22,
//! TM-R18). Both create sessions, so neither has an idempotency layer (§1.6, CR-14): a retry finds its
//! challenge used and gets `409 already_processed`.

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use pvault_core::device::Purpose;
use pvault_core::encoding::{AccountId, DeviceId};
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::authkey::{AuthKeyCheck, verify_auth_key};
use crate::auth::challenge::{self, ChallengeError};
use crate::auth::device_sig::{
    DlParams, check_devsig_blocked, record_devsig_failure, verify_dl_signature,
};
use crate::auth::session::{
    self, IssuedSession, NewSession, absolute_expiry, absolute_expiry_with,
};
use crate::db::accounts::{self, AccountState};
use crate::db::audit::{self, AuditEntry, Outcome};
use crate::db::ceremonies::{self, CeremonyKind};
use crate::db::devices::{self, DeviceRow, RevokeReason};
use crate::db::sessions::SessionKind;
use crate::error::{ApiError, ApiResult};
use crate::gate::NodeIdentity;
use crate::http::encoding::{ApiJson, B64, WireKey32};
use crate::http::ratelimit::{self, keys};
use crate::http::role::{Platform, Role};
use crate::routes::signup_webauthn::ceremony;
use crate::state::AppState;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LoginReq {
    account_id: AccountId,
    device_id: DeviceId,
    challenge: B64<32>,
    auth_key: WireKey32,
    device_sig: B64<64>,
    boot_marker: Option<B64<16>>,
    ceremony_id: Option<B64<16>>,
    /// Keyless web sign-in, second call (api.md §19.1 row 8): the approved approval.
    #[serde(default)]
    approval_id: Option<B64<16>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UnlockReq {
    account_id: AccountId,
    device_id: DeviceId,
    challenge: B64<32>,
    device_sig: B64<64>,
    boot_marker: B64<16>,
}

/// Maps a refused challenge on a session-creating endpoint: a **used** one means a request with it was
/// already processed (§1.6: `409 already_processed`, the client starts over); anything else is `other`.
fn challenge_refused(e: ChallengeError, other: fn() -> ApiError) -> ApiError {
    match e {
        ChallengeError::Used => ApiError::already_processed(),
        _ => other(),
    }
}

/// The audit row of a refused login or unlock (`detail.reason`).
fn refused(
    event: &str,
    outcome: Outcome,
    account: AccountId,
    device: DeviceId,
    node: &NodeIdentity,
    reason: &str,
) -> AuditEntry {
    AuditEntry::new(event, outcome)
        .account(account)
        .device(device)
        .node(node)
        .detail(json!({ "reason": reason }))
}

fn revoked_error(d: &DeviceRow) -> Option<ApiError> {
    d.revoked_at.map(|at| {
        ApiError::device_revoked(d.revoke_reason.unwrap_or(RevokeReason::User).as_str(), at)
    })
}

/// The web viewer's `login` ceremony (D43): exists, kind `login`, same account and device, bound to
/// this login's challenge; then [`ceremony::take_satisfied`] (satisfied, unconsumed, unexpired)
/// consumes it. Any mismatch or failure → `false` (the caller answers `403 webauthn_required`).
fn take_web_ceremony(
    c: &Connection,
    now: i64,
    ceremony_id: Option<[u8; 16]>,
    account: &AccountId,
    device: &DeviceId,
    challenge: &[u8; 32],
) -> ApiResult<bool> {
    let Some(id) = ceremony_id else {
        return Ok(false);
    };
    let Some(row) = ceremonies::get(c, &id)? else {
        return Ok(false);
    };
    let bound = row.kind == CeremonyKind::Login
        && row.account_id.as_ref() == Some(account)
        && row.device_id.as_ref() == Some(device)
        && row.bound_challenge.as_ref() == Some(challenge);
    if !bound {
        return Ok(false);
    }
    match ceremony::take_satisfied(c, &id, CeremonyKind::Login, now) {
        Ok(_) => Ok(true),
        Err(e) if e.status.is_server_error() => Err(e),
        Err(_) => Ok(false),
    }
}

/// `auth/login`, in the order of api.md §4.3: rate limit → challenge → `AuthKey` → device exists and
/// is not revoked → `device_sig` → (web) ceremony → session (`mp`, or `web` for a web device),
/// `last_mp_login_at = now`, `boot_marker` (native only), audit `login`.
///
/// The device signature is *checked* (a pure computation) before the `AuthKey` so that a wrong
/// `AuthKey` carrying a valid enrolled-device signature counts toward that device's cap (api.md §1.8);
/// its *result* is acted on only at its place in the order.
pub(super) async fn login(
    State(s): State<AppState>,
    node: NodeIdentity,
    ApiJson(b): ApiJson<LoginReq>,
) -> ApiResult<Response> {
    let LoginReq {
        account_id,
        device_id,
        challenge: B64(ch),
        auth_key,
        device_sig: B64(sig),
        boot_marker,
        ceremony_id,
        approval_id,
    } = b;
    let approval_id = approval_id.map(|a| a.0);
    let auth_key = auth_key.into_auth_key();
    let now = s.now();

    // 1. Rate limits (AuthKey per (account, node); device-signature block of the claimed device from
    //    this node only, never from other nodes: review 2026-11-13, finding 1).
    let nk = keys::auth_key(&account_id, &node.node_stable_id);
    let n1 = node.clone();
    let device =
        s.db.read(move |c| {
            ratelimit::check_blocked(c, &nk, now)?;
            check_devsig_blocked(c, &device_id, &n1, now)?;
            devices::get_for_account(c, &account_id, &device_id)
        })
        .await?;

    // 2. Challenge: unused, purpose `login`, bound to (account, device). Burnt whatever happens next.
    let consumed =
        s.db.write_always(move |c| match &approval_id {
            // Keyless web sign-in, second call: the challenge is reserved for that approval.
            // Checked here, spent with the session below once the approval was taken.
            Some(a) => {
                challenge::check_reserved(c, now, &ch, Purpose::Login, &account_id, &device_id, a)
            }
            None => challenge::consume(c, now, &ch, Purpose::Login, &account_id, &device_id),
        })
        .await?;
    if let Err(e) = consumed {
        return Err(challenge_refused(e, ApiError::invalid_credentials));
    }

    let sig_ok = match &device {
        Some(d) => {
            let pk = d.public_key()?;
            verify_dl_signature(
                &DlParams {
                    purpose: Purpose::Login,
                    account_id,
                    device_id,
                    sign_alg: d.sign_alg,
                    public_key: &pk,
                    auth_key: Some(&auth_key),
                },
                &ch,
                &sig,
            )
            .is_ok()
        }
        None => false,
    };

    // 3. AuthKey (a dummy Argon2id for an unknown or decoy account, CR-20).
    let checked = verify_auth_key(
        &s,
        AuthKeyCheck {
            account_id,
            node: &node,
            auth_key: &auth_key,
            signed_by_device: sig_ok.then_some(device_id),
        },
    )
    .await;
    drop(auth_key);
    if let Err(e) = checked {
        if device.is_some() && e.code == "invalid_credentials" {
            let n = node.clone();
            s.db.write(move |c| {
                audit::record(
                    c,
                    now,
                    &refused(
                        "login_failed",
                        Outcome::Fail,
                        account_id,
                        device_id,
                        &n,
                        "auth_key",
                    ),
                )
                .map(drop)
            })
            .await?;
        }
        return Err(e);
    }

    // 4. Device exists for the account and is not revoked.
    let Some(d) = device else {
        return Err(ApiError::invalid_credentials());
    };
    if let Some(e) = revoked_error(&d) {
        let n = node.clone();
        s.db.write(move |c| {
            audit::record(
                c,
                now,
                &refused(
                    "login_failed",
                    Outcome::Denied,
                    account_id,
                    device_id,
                    &n,
                    "device_revoked",
                ),
            )
            .map(drop)
        })
        .await?;
        return Err(e);
    }

    // 5. Device-login signature.
    if !sig_ok {
        let n = node.clone();
        s.db.write(move |c| {
            record_devsig_failure(c, &device_id, &n, now)?;
            audit::record(
                c,
                now,
                &refused(
                    "login_failed",
                    Outcome::Fail,
                    account_id,
                    device_id,
                    &n,
                    "device_sig",
                ),
            )
            .map(drop)
        })
        .await?;
        return Err(ApiError::signature_invalid());
    }

    // 6a. Keyless web sign-in, first call (api.md §19.1 row 8, crypto §26.4): the checks above
    //     passed; answer `202 {approval}` and reserve the challenge for it (no session).
    if d.platform == Platform::Web && approval_id.is_none() && s.config.policy.feature_web_viewer {
        let (pol, rng, n2) = (s.config.policy.clone(), s.rng.clone(), node.clone());
        let gate = s.gate.clone();
        let d2 = d.clone();
        let out = s
            .db
            .write(move |c| -> ApiResult<Option<Value>> {
                if !crate::keyless::actions::keyless_now(c, &account_id, &pol, now)? {
                    return Ok(None);
                }
                if !gate.source_allowed_for_keyless(n2.peer_ip) {
                    return Err(ApiError::source_not_allowed());
                }
                let created = crate::keyless::approvals::create(
                    c,
                    rng.as_ref(),
                    &account_id,
                    crate::db::approvals::Kind::WebLogin,
                    &crate::keyless::approvals::Requester {
                        device_id,
                        sign_alg: d2.sign_alg.code(),
                        sign_pk: &d2.sign_pk,
                        name: &d2.name,
                        platform: d2.platform.as_str(),
                    },
                    &ch,
                    &n2,
                    now,
                )?;
                Ok(Some(serde_json::json!({ "approval": crate::keyless::approvals::creator_json(&created) })))
            })
            .await?;
        if let Some(v) = out {
            return Ok((
                http::StatusCode::ACCEPTED,
                crate::http::encoding::ApiJson(v),
            )
                .into_response());
        }
    }

    // 6–7. Web ceremony (or keyless approval), then the session, in one transaction.
    let native = d.platform.role() == Role::Native;
    let boot_marker = if native {
        boot_marker.map(|b| b.0)
    } else {
        None
    };
    let ceremony_id = ceremony_id.map(|c| c.0);
    let rng = s.rng.clone();
    let binding = s.config.policy.peer_binding;
    let pol = s.config.clone();
    let web_on = s.config.policy.feature_web_viewer;
    let issued =
        s.db.write(move |c| -> ApiResult<Result<IssuedSession, ApiError>> {
            let Some(d) = devices::get_for_account(c, &account_id, &device_id)? else {
                return Ok(Err(ApiError::invalid_credentials()));
            };
            if let Some(e) = revoked_error(&d) {
                return Ok(Err(e));
            }
            let acct = accounts::get(c, &account_id)?.ok_or_else(ApiError::internal)?;
            if d.platform == Platform::Web && !web_on {
                return Ok(Err(ApiError::feature_disabled()));
            }
            let kind = if d.platform == Platform::Web && approval_id.is_some() {
                let a = approval_id.as_ref().ok_or_else(ApiError::internal)?;
                match crate::keyless::approvals::take(
                    c,
                    &pol.policy,
                    a,
                    &account_id,
                    &device_id,
                    &d.sign_pk,
                    &ch,
                    now,
                ) {
                    Ok(_) => {}
                    Err(e) if e.status.is_client_error() => return Ok(Err(e)),
                    Err(e) => return Err(e),
                }
                if challenge::consume_reserved(
                    c,
                    now,
                    &ch,
                    Purpose::Login,
                    &account_id,
                    &device_id,
                    a,
                )?
                .is_err()
                {
                    return Ok(Err(ApiError::invalid_credentials()));
                }
                SessionKind::Web
            } else if d.platform == Platform::Web {
                if !take_web_ceremony(c, now, ceremony_id, &account_id, &device_id, &ch)? {
                    audit::record(
                        c,
                        now,
                        &refused(
                            "login_failed",
                            Outcome::Denied,
                            account_id,
                            device_id,
                            &node,
                            "webauthn_required",
                        ),
                    )
                    .map(drop)?;
                    return Ok(Err(ApiError::webauthn_required()));
                }
                SessionKind::Web
            } else {
                SessionKind::Mp
            };
            devices::set_mp_login(c, &device_id, now, boot_marker.as_ref())?;
            let issued = session::create(
                c,
                rng.as_ref(),
                now,
                &NewSession {
                    account_id,
                    device_id,
                    kind,
                    node_stable_id: node.session_key(binding),
                    absolute_expires_at: absolute_expiry_with(
                        kind,
                        now,
                        now,
                        pol.policy.mp_age(acct.mp_max_age_s),
                        pol.policy.web_session_ms(),
                    ),
                    account_state: acct.state,
                },
            )?;
            audit::record(
                c,
                now,
                &AuditEntry::new("login", Outcome::Ok)
                    .account(account_id)
                    .device(device_id)
                    .session(issued.session_id)
                    .node(&node)
                    .detail(json!({ "kind": kind.as_str() })),
            )?;
            Ok(Ok(issued))
        })
        .await??;
    Ok(issued.into_response_with(json!({})))
}

/// Why a quick unlock is refused (api.md §4.6 table), in check order after the signature.
fn unlock_refusal(
    d: &DeviceRow,
    acct_state: AccountState,
    max_age_s: i64,
    now: i64,
    marker: &[u8; 16],
) -> Option<(ApiError, &'static str)> {
    if let Some(e) = revoked_error(d) {
        return Some((e, "device_revoked"));
    }
    if acct_state != AccountState::Active {
        return Some((
            ApiError::forbidden().with_details(json!({ "reason": "account_state" })),
            "account_state",
        ));
    }
    if !d.quick_unlock {
        return Some((ApiError::mp_required("not_supported"), "not_supported"));
    }
    let Some(last) = d.last_mp_login_at else {
        return Some((ApiError::mp_required("mp_changed"), "mp_changed"));
    };
    if now.saturating_sub(last) > max_age_s.saturating_mul(1000) {
        return Some((ApiError::mp_required("mp_age"), "mp_age"));
    }
    if d.boot_marker.as_ref() != Some(marker) {
        return Some((ApiError::mp_required("restart"), "restart"));
    }
    None
}

/// `auth/unlock` (quick unlock): challenge (`unlock`) → device of the account → device-login signature
/// (zero `auth_key_hash`) → client role native → the §4.6 checks (revoked, account active,
/// `quick_unlock`, `last_mp_login_at` set, age ≤ `mp_max_age_s`, same `boot_marker`) → session `unlock`
/// with `absolute_expires_at = last_mp_login_at + mp_max_age_s`.
///
/// Nothing about the device's state is revealed before its signature verifies: an unknown device or a
/// bad signature is `401 signature_invalid`. Refusals are audited as `unlock_refused`. Refusals return
/// `Ok(Err(..))` from the transaction so the burnt challenge, the failure count and the audit row
/// commit; a database error rolls everything back.
pub(super) async fn unlock(
    State(s): State<AppState>,
    node: NodeIdentity,
    ApiJson(b): ApiJson<UnlockReq>,
) -> ApiResult<Response> {
    let UnlockReq {
        account_id,
        device_id,
        challenge: B64(ch),
        device_sig: B64(sig),
        boot_marker: B64(marker),
    } = b;
    let now = s.now();
    let rng = s.rng.clone();
    let binding = s.config.policy.peer_binding;
    let ceiling = s.config.policy.mp_max_age_s;
    let n1 = node.clone();
    s.db.read(move |c| check_devsig_blocked(c, &device_id, &n1, now))
        .await?;
    let issued =
        s.db.write(move |c| -> ApiResult<Result<IssuedSession, ApiError>> {
            if let Err(e) =
                challenge::consume(c, now, &ch, Purpose::Unlock, &account_id, &device_id)?
            {
                return Ok(Err(challenge_refused(e, ApiError::signature_invalid)));
            }
            let Some(d) = devices::get_for_account(c, &account_id, &device_id)? else {
                return Ok(Err(ApiError::signature_invalid()));
            };
            let pk = d.public_key()?;
            let verified = verify_dl_signature(
                &DlParams {
                    purpose: Purpose::Unlock,
                    account_id,
                    device_id,
                    sign_alg: d.sign_alg,
                    public_key: &pk,
                    auth_key: None,
                },
                &ch,
                &sig,
            );
            if verified.is_err() {
                record_devsig_failure(c, &device_id, &node, now)?;
                audit::record(
                    c,
                    now,
                    &refused(
                        "unlock_refused",
                        Outcome::Fail,
                        account_id,
                        device_id,
                        &node,
                        "device_sig",
                    ),
                )
                .map(drop)?;
                return Ok(Err(ApiError::signature_invalid()));
            }
            // SPEC-DEVIATION: api.md §4.16 puts the role check before every other check; for this
            // session-less route the role is the stored device's, so it comes after the signature to
            // reveal nothing about a device to a caller that can't sign for it (written into §4.6).
            let role = d.platform.role();
            if role != Role::Native {
                return Ok(Err(ApiError::native_app_required(role.as_str())));
            }
            let acct = accounts::get(c, &account_id)?.ok_or_else(ApiError::internal)?;
            if let Some((e, reason)) =
                unlock_refusal(&d, acct.state, acct.mp_max_age_s.min(ceiling), now, &marker)
            {
                audit::record(
                    c,
                    now,
                    &refused(
                        "unlock_refused",
                        Outcome::Denied,
                        account_id,
                        device_id,
                        &node,
                        reason,
                    ),
                )?;
                return Ok(Err(e));
            }
            let last = d.last_mp_login_at.unwrap_or(now);
            let issued = session::create(
                c,
                rng.as_ref(),
                now,
                &NewSession {
                    account_id,
                    device_id,
                    kind: SessionKind::Unlock,
                    node_stable_id: node.session_key(binding),
                    absolute_expires_at: absolute_expiry(
                        SessionKind::Unlock,
                        now,
                        last,
                        acct.mp_max_age_s.min(ceiling),
                    ),
                    account_state: acct.state,
                },
            )?;
            audit::record(
                c,
                now,
                &AuditEntry::new("unlock", Outcome::Ok)
                    .account(account_id)
                    .device(device_id)
                    .session(issued.session_id)
                    .node(&node),
            )?;
            Ok(Ok(issued))
        })
        .await??;
    Ok(issued.into_response_with(json!({})))
}
