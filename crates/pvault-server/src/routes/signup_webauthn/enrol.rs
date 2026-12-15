//! Device enrolment (api.md §4.4, D5a, D38): `POST /v1/enrol/begin` (row 10) and
//! `POST /v1/enrol/finish` (row 11). A new device proves the `MP` (`AuthKey`) at begin and a YubiKey
//! (the `enrol` ceremony, satisfied through `POST /v1/ceremonies/{id}`), and binds its new
//! `DeviceSignKP` with a device-login signature at finish.

use axum::extract::State;
use axum::response::Response;
use pvault_core::device::{DevicePublicKey, Purpose, SignAlg};
use pvault_core::encoding::{AccountId, encode_b64url};
use serde::Deserialize;
use serde_json::{Value, json};

use super::ceremony::{Begin, CeremonyDevice, create_assertion, take_satisfied};
use super::store;
use super::wire::{DeviceIn, field_error, fingerprint_text};
use crate::auth::authkey::{AuthKeyCheck, verify_auth_key};
use crate::auth::challenge;
use crate::auth::device_sig::{
    DlParams, check_devsig_blocked, record_devsig_failure, verify_dl_signature,
};
use crate::auth::session::{self, NewSession};
use crate::db::accounts::{self, AccountState};
use crate::db::audit::{self, AuditEntry, Outcome};
use crate::db::ceremonies::{self, CeremonyKind};
use crate::db::devices::{self, DeviceRow};
use crate::db::events;
use crate::db::sessions::SessionKind;
use crate::error::{ApiError, ApiResult};
use crate::gate::NodeIdentity;
use crate::http::encoding::{ApiJson, B64, B64Bytes, WireKey32};
use crate::http::ratelimit::ThrottleKind;
use crate::http::role::{Platform, Roles};
use crate::routes::misc::push::{Alert, enqueue_alert_note};
use crate::state::AppState;
use crate::webauthn::{Reason, RelyingParty};

/// Row 10 body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolBeginReq {
    /// The account (from `prelogin`).
    pub account_id: AccountId,
    /// `AuthKey` (verified, then dropped).
    pub auth_key: WireKey32,
    /// The new device (any platform enrols itself, api.md §4.16).
    pub device: DeviceIn,
    /// A row-71 attestation challenge the device made its keys with (D92 Q-A): it becomes the
    /// flow's `enrol` challenge.
    #[serde(default)]
    pub attest_challenge: Option<B64<32>>,
}

/// Row 10: `{account_id, auth_key, device}` → `{ceremony, challenge, challenge_expires_at,
/// fingerprint}`.
///
/// Order: the per-node throttle (10 / min, 429) → `device` checks (400) → `AuthKey` (rate limit per `(account, node)`, dummy Argon2id for an
/// unknown account, failures count as login failures, `401 invalid_credentials`) → account `active`
/// (a pending recovery doesn't block enrolment; `needs_security_keys` → `403 forbidden`) → device id
/// unused → an `enrol` challenge (5 min) for `(account, device_id)` and an `enrol` ceremony (get, over
/// the account's keys) bound to `(account, device_id, sign_pk)`, TTL 5 min.
pub async fn enrol_begin(
    State(state): State<AppState>,
    node: NodeIdentity,
    ApiJson(req): ApiJson<EnrolBeginReq>,
) -> ApiResult<ApiJson<Value>> {
    // Per node, before anything that costs (the AuthKey reservation, the dummy Argon2id, the
    // rate_limits / alert / audit rows): the AuthKey counter is keyed by the caller-chosen
    // account_id, so it alone doesn't bound a node that rotates it (audit run 1, C5).
    state
        .throttle
        .check(ThrottleKind::EnrolBegin, &node.node_stable_id, state.now())?;
    let device = req.device.validate(Roles::ANY)?;
    // install-policy §3.10 option 34: no web viewer devices while it is off.
    if device.platform == Platform::Web && !state.config.policy.feature_web_viewer {
        return Err(ApiError::feature_disabled());
    }
    state
        .config
        .policy
        .check_software_key(device.platform, device.sign_alg)?;
    let account_id = req.account_id;
    let auth_key = req.auth_key.into_auth_key();
    let check = verify_auth_key(
        &state,
        AuthKeyCheck {
            account_id,
            node: &node,
            auth_key: &auth_key,
            signed_by_device: None,
        },
    )
    .await;
    drop(auth_key);
    if let Err(e) = check {
        if e.code == "invalid_credentials" {
            let (n, now) = (node.clone(), state.now());
            state
                .db
                .write(move |c| {
                    audit::record(
                        c,
                        now,
                        &AuditEntry::new("login_failed", Outcome::Fail)
                            .account(account_id)
                            .node(&n)
                            .detail(json!({ "endpoint": "enrol/begin" })),
                    )
                    .map(drop)
                })
                .await?;
        }
        return Err(e);
    }
    let rp = RelyingParty::from_config(&state.config)?;
    let now = state.now();
    let attest = req.attest_challenge.map(|b| b.0);
    if let Some(ch) = attest {
        challenge::spend_attest(
            &state.db,
            now,
            ch,
            Purpose::Enrol,
            account_id,
            device.device_id,
        )
        .await?;
    }
    let st = state.clone();
    let out = state
        .db
        .write(move |c| {
            let account =
                accounts::get(c, &account_id)?.ok_or_else(ApiError::invalid_credentials)?;
            if account.state != AccountState::Active {
                return Err(
                    ApiError::forbidden().with_details(json!({ "reason": "account_state" }))
                );
            }
            if devices::get(c, &device.device_id)?.is_some() {
                return Err(field_error("device.device_id"));
            }
            let rng = st.rng.as_ref();
            // Keyless account (crypto §26.4): an approval by an enrolled device instead of a ceremony,
            // only from an allowed network source; a native platform needs a hardware key.
            if crate::keyless::actions::keyless_now(c, &account_id, &st.config.policy, now)? {
                if !st.gate.source_allowed_for_keyless(node.peer_ip) {
                    return Err(ApiError::source_not_allowed());
                }
                crate::keyless::register::require_hardware(
                    device.platform,
                    device.sign_alg.code(),
                )?;
                let ch = challenge::issue_for_flow(
                    c,
                    rng,
                    now,
                    &account_id,
                    &device.device_id,
                    Purpose::Enrol,
                    attest.as_ref(),
                )?;
                let created = crate::keyless::approvals::create(
                    c,
                    rng,
                    &account_id,
                    crate::db::approvals::Kind::Enrol,
                    &crate::keyless::approvals::Requester {
                        device_id: device.device_id,
                        sign_alg: device.sign_alg.code(),
                        sign_pk: &device.sign_pk,
                        name: &device.name,
                        platform: device.platform.as_str(),
                    },
                    &ch.challenge,
                    &node,
                    now,
                )?;
                return Ok(json!({
                    "approval": crate::keyless::approvals::creator_json(&created),
                    "challenge": encode_b64url(&ch.challenge),
                    "challenge_expires_at": created.row.expires_at,
                    "fingerprint": fingerprint_text(&device.sign_pk),
                }));
            }
            let ch = challenge::issue_for_flow(
                c,
                rng,
                now,
                &account_id,
                &device.device_id,
                Purpose::Enrol,
                attest.as_ref(),
            )?;
            let cd = CeremonyDevice {
                device_id: device.device_id,
                name: device.name.clone(),
                platform: device.platform,
                sign_alg: device.sign_alg,
                sign_pk: device.sign_pk.clone(),
            };
            let allowed = store::list_credentials(c, &account_id)?;
            let cer = create_assertion(
                c,
                &rp,
                rng,
                now,
                &Begin {
                    kind: CeremonyKind::Enrol,
                    account_id: Some(account_id),
                    purpose: None,
                    window_id: None,
                    authenticated: true,
                    device: &cd,
                    session_id: None,
                    exclude_credential: None,
                    stepup_target: None,
                    bound_challenge: None,
                    node: &node,
                },
                &allowed,
            )?;
            Ok(json!({
                "ceremony": cer.to_json(),
                "challenge": encode_b64url(&ch.challenge),
                "challenge_expires_at": ch.expires_at,
                "fingerprint": fingerprint_text(&device.sign_pk),
            }))
        })
        .await?;
    Ok(ApiJson(out))
}

/// Row 11 body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolFinishReq {
    /// The satisfied `enrol` ceremony (keyed accounts).
    #[serde(default)]
    pub ceremony_id: Option<B64<16>>,
    /// The approved approval (keyless accounts, crypto §26.4).
    #[serde(default)]
    pub approval_id: Option<B64<16>>,
    /// The `enrol` challenge from `enrol/begin`.
    pub challenge: B64<32>,
    /// Device-login signature, purpose `enrol`, 32 zero bytes for `auth_key_hash` (CR-11).
    pub device_sig: B64Bytes,
    /// Keyless: the new device's approval key (crypto §26.5).
    #[serde(default)]
    pub approval_key: Option<B64<65>>,
    /// Its proof of possession.
    #[serde(default)]
    pub approval_key_sig: Option<B64<64>>,
    /// The device key's signature over the same message.
    #[serde(default)]
    pub approval_key_device_sig: Option<B64<64>>,
    /// Platform key attestation (crypto §26.11).
    #[serde(default)]
    pub attestation: Option<pvault_core::client::Attestation>,
}

/// Where an enrolment's device binding comes from.
#[derive(Debug, Clone)]
enum Source {
    Ceremony([u8; 16]),
    Approval([u8; 16]),
}

/// Row 11: `{ceremony_id, challenge, device_sig}` → `{session}`. Not idempotency-cached (it creates a
/// session, CR-14); a retry gets `409 already_processed`.
///
/// Order: the ceremony exists and is an `enrol` one (404) → the device isn't blocked for signature
/// failures from this node (429, per `(device, node)`) → the device-login signature with the `sign_pk` the ceremony is bound to (`401
/// signature_invalid`: the challenge is burnt and the failure counted) → one transaction: the
/// ceremony satisfied, not consumed (409), not expired (410), its origin fits the platform (D38), the
/// challenge consumed, the account `active`, the device id unused; the `devices` row
/// (`enrolled_with_credential`, `enrolled_node`, `enrolled_origin`), a session (`mp`, or `web` for a
/// web device), audit `device_enrolled`, account event, Pushover "New device enrolled".
pub async fn enrol_finish(
    State(state): State<AppState>,
    node: NodeIdentity,
    ApiJson(req): ApiJson<EnrolFinishReq>,
) -> ApiResult<Response> {
    let now = state.now();
    let source = match (req.ceremony_id.as_ref(), req.approval_id.as_ref()) {
        (Some(c), None) => Source::Ceremony(c.0),
        (None, Some(a)) => Source::Approval(a.0),
        _ => return Err(ApiError::bad_request()),
    };
    let src = source.clone();
    type Binding = (
        AccountId,
        pvault_core::encoding::DeviceId,
        Option<Platform>,
        Option<SignAlg>,
        Option<Vec<u8>>,
        Option<String>,
    );
    let binding: Binding = state
        .db
        .read(move |c| -> ApiResult<Binding> {
            match src {
                Source::Ceremony(id) => {
                    let row = ceremonies::get(c, &id)?
                        .filter(|r| r.kind == CeremonyKind::Enrol)
                        .ok_or_else(ApiError::not_found)?;
                    let (Some(a), Some(d)) = (row.account_id, row.device_id) else {
                        tracing::error!("enrol ceremony without its device binding");
                        return Err(ApiError::internal());
                    };
                    Ok((
                        a,
                        d,
                        row.platform.as_deref().and_then(Platform::parse),
                        row.sign_alg.and_then(|a| SignAlg::from_code(a).ok()),
                        row.sign_pk.clone(),
                        row.device_name.clone(),
                    ))
                }
                Source::Approval(id) => {
                    let a = crate::db::approvals::get(c, &id)?
                        .filter(|a| a.kind == "enrol")
                        .ok_or_else(ApiError::not_found)?;
                    Ok((
                        a.account_id,
                        a.device_id,
                        Platform::parse(&a.platform),
                        SignAlg::from_code(a.sign_alg).ok(),
                        Some(a.sign_pk.clone()),
                        Some(a.device_name.clone()),
                    ))
                }
            }
        })
        .await?;
    let (account_id, device_id, Some(platform), Some(alg), Some(sign_pk), Some(name)) = binding
    else {
        tracing::error!("enrolment without its device binding");
        return Err(ApiError::internal());
    };
    let n1 = node.clone();
    state
        .db
        .read(move |c| check_devsig_blocked(c, &device_id, &n1, now))
        .await?;
    let pk = DevicePublicKey::from_bytes(alg, &sign_pk).map_err(|_| ApiError::internal())?;
    let ch = req.challenge.0;
    let dl = DlParams {
        purpose: Purpose::Enrol,
        account_id,
        device_id,
        sign_alg: alg,
        public_key: &pk,
        auth_key: None,
    };
    if verify_dl_signature(&dl, &ch, &req.device_sig.0).is_err() {
        let n2 = node.clone();
        state
            .db
            .write_always(move |c| {
                let _ = challenge::consume(c, now, &ch, Purpose::Enrol, &account_id, &device_id)?;
                record_devsig_failure(c, &device_id, &n2, now)?;
                Err(ApiError::signature_invalid())
            })
            .await?;
        return Err(ApiError::signature_invalid());
    }

    let rp = RelyingParty::from_config(&state.config)?;
    let allowed_origin = rp.origins().for_platform(platform).map(str::to_owned);
    // Keyless: the approval key and attestation of a native device (crypto §26.5, §26.11). Keyed:
    // the same fields are optional and recorded when sent (§26.11, D92 Q-A).
    let fields = crate::keyless::register::Fields {
        approval_key: req.approval_key.as_ref().map(|b| b.0),
        approval_key_sig: req.approval_key_sig.as_ref().map(|b| b.0),
        approval_key_device_sig: req.approval_key_device_sig.as_ref().map(|b| b.0),
        attestation: req.attestation.clone(),
    };
    let keyless_reg = match source {
        Source::Approval(_) => Some(
            crate::keyless::register::Registration::check(
                &state, &fields, account_id, device_id, platform, alg, &sign_pk, ch, ch,
            )
            .await?,
        ),
        Source::Ceremony(_) if fields.any() => Some(
            crate::keyless::register::Registration::check_optional(
                &state, &fields, account_id, device_id, platform, alg, &sign_pk, ch,
            )
            .await?,
        ),
        Source::Ceremony(_) => None,
    };
    let st = state.clone();
    let binding = state.config.policy.peer_binding;
    let pol = state.config.clone();
    let issued = state
        .db
        .write(move |c| {
            // (origin, credential, the last MP proof = AuthKey at begin, CR-11)
            let (origin, credential, last_mp) = match &source {
                Source::Ceremony(id) => {
                    let row = take_satisfied(c, id, CeremonyKind::Enrol, now)?;
                    let origin = row.satisfied_origin.clone().unwrap_or_default();
                    if allowed_origin.as_deref() != Some(origin.as_str()) {
                        return Err(Reason::WrongOrigin.to_error());
                    }
                    if challenge::consume(c, now, &ch, Purpose::Enrol, &account_id, &device_id)?
                        .is_err()
                    {
                        return Err(ApiError::signature_invalid());
                    }
                    (origin, row.satisfied_credential.clone(), row.created_at)
                }
                Source::Approval(id) => {
                    let a = crate::keyless::approvals::take(
                        c,
                        &pol.policy,
                        id,
                        &account_id,
                        &device_id,
                        &sign_pk,
                        &ch,
                        now,
                    )?;
                    if challenge::consume_reserved(
                        c,
                        now,
                        &ch,
                        Purpose::Enrol,
                        &account_id,
                        &device_id,
                        id,
                    )?
                    .is_err()
                    {
                        return Err(ApiError::signature_invalid());
                    }
                    (
                        crate::keyless::register::origin_label(&st, platform),
                        None,
                        a.created_at,
                    )
                }
            };
            let account = accounts::get(c, &account_id)?.ok_or_else(ApiError::internal)?;
            if account.state != AccountState::Active {
                return Err(
                    ApiError::forbidden().with_details(json!({ "reason": "account_state" }))
                );
            }
            if devices::get(c, &device_id)?.is_some() {
                return Err(field_error("device.device_id"));
            }
            pol.policy.check_device_count(c, &account_id)?;
            devices::insert(
                c,
                &DeviceRow {
                    device_id,
                    account_id,
                    name: name.clone(),
                    platform,
                    sign_alg: alg,
                    sign_pk: sign_pk.clone(),
                    quick_unlock: devices::quick_unlock_for(platform, alg),
                    enrolled_at: now,
                    enrolled_with_credential: credential.clone(),
                    enrolled_node: node.node_stable_id.clone(),
                    last_seen_at: Some(now),
                    last_seen_node: Some(node.node_stable_id.clone()),
                    last_mp_login_at: Some(last_mp),
                    boot_marker: None,
                    revoked_at: None,
                    revoked_by: None,
                    revoke_reason: None,
                    enrolled_origin: origin.clone(),
                },
            )?;
            let kind = if platform == Platform::Web {
                SessionKind::Web
            } else {
                SessionKind::Mp
            };
            let issued = session::create(
                c,
                st.rng.as_ref(),
                now,
                &NewSession {
                    account_id,
                    device_id,
                    kind,
                    node_stable_id: node.session_key(binding),
                    absolute_expires_at: session::absolute_expiry_with(
                        kind,
                        now,
                        last_mp,
                        pol.policy.mp_age(account.mp_max_age_s),
                        pol.policy.web_session_ms(),
                    ),
                    account_state: account.state,
                },
            )?;
            let mut e = AuditEntry::new("device_enrolled", Outcome::Ok)
                .account(account_id)
                .device(device_id)
                .session(issued.session_id)
                .node(&node)
                .origin(&origin)
                .detail(json!({ "platform": platform.as_str() }));
            if let Some(cid) = &credential {
                e = e.credential(cid);
            }
            if let Some(reg) = &keyless_reg {
                reg.apply(c, &st, now)?;
            }
            audit::record(c, now, &e)?;
            events::record(
                c,
                &account_id,
                now,
                "device_enrolled",
                &json!({
                    "device_id": device_id.to_b64url(),
                    "name": name,
                    "platform": platform.as_str(),
                    "node_name": node.node_name,
                }),
            )?;
            enqueue_alert_note(
                c,
                now,
                Alert::DeviceEnrolled,
                Some(&name),
                Some(&node.node_name),
                Some(&format!("Platform: {}.", platform.as_str())),
            )?;
            Ok(issued)
        })
        .await?;
    Ok(issued.into_response_with(json!({})))
}
