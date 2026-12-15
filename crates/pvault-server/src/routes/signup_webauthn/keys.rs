//! Security keys (api.md §4.11, D18, D38, TM-R17): rows 19–23. Native apps only; key operations need
//! an `mp` session (an `unlock` session may only read, api.md §4.8a), except the list.

use axum::extract::State;
use axum::http::StatusCode;
use pvault_core::device::{OpTarget, StepUpPurpose};
use pvault_core::encoding::{decode_b64url, encode_b64url};
use serde::Deserialize;
use serde_json::{Value, json};
use webauthn_rs::prelude::Uuid;

use super::ceremony::{Begin, PendingKey, create_registration, device_of_session, take_satisfied};
use super::store::{self, CredentialRow};
use super::wire::{credential_fingerprint_text, field_error, validate_label};
use crate::auth::authkey::{AuthKeyCheck, verify_auth_key};
use crate::auth::device_sig::{
    DeviceOp, SecurityKeyBeginOp, SecurityKeyDeleteOp, SecurityKeyFinishOp,
};
use crate::auth::session::{Authed, SessionCtx};
use crate::auth::stepup;
use crate::db::accounts::{self, AccountState};
use crate::db::audit::{self, AuditEntry, Outcome};
use crate::db::ceremonies::CeremonyKind;
use crate::db::events;
use crate::db::sessions::{self, SessionKind};
use crate::error::{ApiError, ApiResult};
use crate::http::encoding::{ApiJson, ApiPath, B64, B64Bytes, WireKey32};
use crate::http::role::NativeOnly;
use crate::routes::misc::push::{Alert, clean_name, enqueue_alert_note};
use crate::state::AppState;
use crate::webauthn::{Reason, RelyingParty};

/// The minimum number of keys of an `active` account under Strict (D18, TM-R17; the server uses
/// `policy.accounts.min_security_keys`).
pub const MIN_KEYS: i64 = 2;
/// Longest credential id (WebAuthn: 1023 B).
pub const CREDENTIAL_ID_MAX: usize = 1023;

/// `{credential_id, credential_fingerprint, nickname, aaguid, model, created_at, last_used_at,
/// created_origin}`. `credential_fingerprint` lets the app compare the key with what its own WebAuthn
/// call created (api.md §4.5).
pub fn key_json(k: &CredentialRow) -> Value {
    key_json_mds(k, (None, None, None))
}

/// [`key_json`] plus the MDS fields of api.md §20.4: `cert_level` (`L1` … `L3plus`), `mds_no`,
/// `flag` (`null` or the compromise status).
pub fn key_json_mds(
    k: &CredentialRow,
    (cert_level, mds_no, flag): (Option<String>, Option<i64>, Option<String>),
) -> Value {
    json!({
        "cert_level": cert_level,
        "mds_no": mds_no,
        "flag": flag,
        "credential_id": encode_b64url(&k.credential_id),
        "credential_fingerprint": credential_fingerprint_text(&k.credential_id),
        "nickname": k.nickname,
        "aaguid": Uuid::from_bytes(k.aaguid).hyphenated().to_string(),
        "model": k.model,
        "created_at": k.created_at,
        "last_used_at": k.last_used_at,
        "created_origin": k.created_origin,
    })
}

/// The credential's COSE_Key (RFC 9052 §7, CTAP2 canonical CBOR: kty, alg, then the curve/key
/// parameters) rebuilt from the stored `AttestedPasskey`, for `GET /v1/security-keys` `public_key`
/// (owner 2026-11-25, signed key list): clients compare it with their signed `security_keys` map and
/// use it in the one-time backfill, never as a trust anchor. `None` if the stored JSON doesn't parse.
pub fn cose_public_key(k: &CredentialRow) -> Option<Vec<u8>> {
    use ciborium::value::{Integer, Value as Cbor};
    use webauthn_rs::prelude::{AttestedPasskey, COSEKeyType, Passkey};
    let ap: AttestedPasskey = serde_json::from_slice(&k.credential).ok()?;
    let pk = Passkey::from(&ap);
    let key = pk.get_public_key();
    let int = |i: i64| Cbor::Integer(Integer::from(i));
    let mut m = Vec::new();
    match &key.key {
        COSEKeyType::EC_EC2(e) => {
            m.push((int(1), int(2)));
            m.push((int(3), int(key.type_ as i64)));
            m.push((int(-1), int(e.curve.clone() as i64)));
            m.push((int(-2), Cbor::Bytes(e.x.clone())));
            m.push((int(-3), Cbor::Bytes(e.y.clone())));
        }
        COSEKeyType::EC_OKP(e) => {
            m.push((int(1), int(1)));
            m.push((int(3), int(key.type_ as i64)));
            m.push((int(-1), int(e.curve.clone() as i64)));
            m.push((int(-2), Cbor::Bytes(e.x.clone())));
        }
        COSEKeyType::RSA(r) => {
            m.push((int(1), int(3)));
            m.push((int(3), int(key.type_ as i64)));
            m.push((int(-1), Cbor::Bytes(r.n.clone())));
            m.push((int(-2), Cbor::Bytes(r.e.to_vec())));
        }
    }
    let mut out = Vec::new();
    ciborium::into_writer(&Cbor::Map(m), &mut out).ok()?;
    Some(out)
}

fn require_mp(ctx: &SessionCtx) -> ApiResult<()> {
    ctx.require_kind(&[SessionKind::Mp])
}

fn parse_credential_id(s: &str) -> ApiResult<Vec<u8>> {
    decode_b64url(s)
        .ok()
        .filter(|v| !v.is_empty() && v.len() <= CREDENTIAL_ID_MAX)
        .ok_or_else(|| field_error("credential_id"))
}

async fn check_auth_key(state: &AppState, ctx: &SessionCtx, key: WireKey32) -> ApiResult<()> {
    let auth_key = key.into_auth_key();
    verify_auth_key(
        state,
        AuthKeyCheck {
            account_id: ctx.account_id,
            node: &ctx.node,
            auth_key: &auth_key,
            signed_by_device: Some(ctx.device_id),
        },
    )
    .await
}

// --- row 19 -----------------------------------------------------------------------------------------

/// Row 19: `GET /v1/security-keys` → the account's keys (oldest first). Any session kind of a native
/// device, also while `needs_security_keys` (S\*).
pub async fn list_keys(
    a: Authed<NativeOnly>,
    State(state): State<AppState>,
) -> ApiResult<ApiJson<Value>> {
    let account = a.account_id;
    let keys = state
        .db
        .read(move |c| {
            store::list_credentials(c, &account)?
                .into_iter()
                .map(|k| {
                    let m = store::mds_fields(c, &k.credential_id)?;
                    let mut v = key_json_mds(&k, m);
                    v["public_key"] = json!(cose_public_key(&k).map(|b| encode_b64url(&b)));
                    Ok(v)
                })
                .collect::<ApiResult<Vec<Value>>>()
        })
        .await?;
    Ok(ApiJson(Value::Array(keys)))
}

// --- row 20 -----------------------------------------------------------------------------------------

/// Row 20 body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyBeginReq {
    /// `AuthKey`.
    pub auth_key: WireKey32,
    /// IP-4 (D88, crypto §8.2): the bound key add. No step-up at begin; `finish` needs a `key_add`
    /// step-up whose target is SHA-256 of this ceremony's challenge and records it, with the
    /// registration, as the key's `key_add` evidence. Ignored for keyless accounts and for a
    /// `needs_security_keys` account without a key yet (nothing to make the step-up with).
    #[serde(default)]
    pub bound: bool,
}

/// Row 20: `POST /v1/security-keys/begin {auth_key}` + device-op `0x02` + step-up `key_add` (skipped
/// while `needs_security_keys`) → `{ceremony}` (create). The step-up is consumed here (crypto §8.2).
/// `excludeCredentials` = the account's keys + keys registered in still-open `key_add` ceremonies
/// (api.md §2 rule 1). The ceremony is bound to this session.
pub async fn key_begin(
    a: Authed<NativeOnly>,
    State(state): State<AppState>,
    op: DeviceOp<SecurityKeyBeginOp, KeyBeginReq>,
) -> ApiResult<ApiJson<Value>> {
    let ctx = a.0;
    require_mp(&ctx)?;
    let DeviceOp { msg, body, .. } = op;
    let want_bound = body.bound;
    check_auth_key(&state, &ctx, body.auth_key).await?;
    let rp = RelyingParty::from_config(&state.config)?;
    let now = state.now();
    let st = state.clone();
    let out = state
        .db
        .write(move |c| {
            let account = accounts::get(c, &ctx.account_id)?.ok_or_else(ApiError::internal)?;
            let needs = account.state == AccountState::NeedsSecurityKeys;
            let mut bound = false;
            // Keyless (api.md §19.1 rows 20–21): AK + mp, no step-up (no key); the key is added by
            // the delayed `key_add` that `finish` starts.
            let begun_keyless =
                crate::keyless::actions::keyless_now(c, &ctx.account_id, &st.config.policy, now)?;
            if begun_keyless {
                crate::keyless::require_approver(c, &ctx, now)?;
            } else if want_bound && (!needs || store::count_credentials(c, &ctx.account_id)? > 0) {
                // The step-up comes after begin, bound to this ceremony's challenge; `finish`
                // checks and consumes it. While `needs_security_keys` (after a recovery) it is
                // bound once there is a key to make it with.
                bound = true;
            } else {
                stepup::check_and_consume(c, &ctx.session_id, &msg, false, needs, now)?;
            }
            let mut exclude: Vec<Vec<u8>> = store::list_credentials(c, &ctx.account_id)?
                .into_iter()
                .map(|k| k.credential_id)
                .collect();
            exclude.extend(store::pending_key_add_credentials(c, &ctx.account_id, now)?);
            let device = device_of_session(c, &ctx)?;
            let cer = create_registration(
                c,
                &rp,
                st.rng.as_ref(),
                now,
                &Begin {
                    kind: CeremonyKind::KeyAdd,
                    account_id: Some(ctx.account_id),
                    // A bound key add is marked by the purpose its step-up must have.
                    purpose: bound.then_some(StepUpPurpose::KeyAdd),
                    window_id: None,
                    authenticated: true,
                    device: &device,
                    session_id: Some(ctx.session_id),
                    exclude_credential: None,
                    stepup_target: None,
                    bound_challenge: None,
                    node: &ctx.node,
                },
                *ctx.account_id.as_bytes(),
                &account.username,
                &exclude,
            )?;
            // D105 (a): the mode this begin was decided under; `finish` refuses the other one.
            crate::db::ceremonies::set_begun_keyless(c, &cer.ceremony_id, begun_keyless)?;
            Ok(json!({ "ceremony": cer.to_json() }))
        })
        .await?;
    Ok(ApiJson(out))
}

// --- row 21 -----------------------------------------------------------------------------------------

/// Row 21 body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyFinishReq {
    /// The satisfied `key_add` ceremony this session created.
    pub ceremony_id: B64<16>,
    /// The key's label (1–64 characters).
    pub nickname: String,
    /// Keyless accounts (api.md §19.1 row 21): `AuthKey`.
    #[serde(default)]
    pub auth_key: Option<WireKey32>,
}

/// Row 21: `POST /v1/security-keys/finish {ceremony_id, nickname}` + device-op `0x03` (no step-up of
/// its own: it can only complete the ceremony this session's `begin` created) → the key. In one
/// transaction: the ceremony is a satisfied, unconsumed, unexpired `key_add` of this session (404 if
/// another session's), its origin fits the platform (D38), the credential id is still unused; the row
/// (`sign_count` 0); at the second key a `needs_security_keys` account becomes `active` (api.md
/// §4.11); audit `key_added`, account event, Pushover.
pub async fn key_finish(
    a: Authed<NativeOnly>,
    State(state): State<AppState>,
    op: DeviceOp<SecurityKeyFinishOp, KeyFinishReq>,
) -> ApiResult<axum::response::Response> {
    use axum::response::IntoResponse;
    let ctx = a.0;
    require_mp(&ctx)?;
    let DeviceOp { msg, body, .. } = op;
    let keyless = crate::routes::keyless::is_keyless(&state, &ctx).await?;
    if keyless {
        let key = body.auth_key.ok_or_else(ApiError::approval_required)?;
        check_auth_key(&state, &ctx, key).await?;
    }
    let st = state.clone();
    let nickname = validate_label(&body.nickname, "nickname")?;
    let rp = RelyingParty::from_config(&state.config)?;
    let allowed_origin = rp.origins().for_platform(ctx.platform).map(str::to_owned);
    let now = state.now();
    let id = body.ceremony_id.0;
    let min_keys = state.config.policy.keyed_min_keys();
    let out = state
        .db
        .write(move |c| {
            // IP-9 review M1 (D94): the mode chosen above (it decided between `AuthKey` and the
            // step-up) must still be the account's mode here; the keyless start re-checks it too.
            crate::keyless::require_mode_now(c, &ctx.account_id, &st.config.policy, keyless, now)?;
            if keyless {
                crate::keyless::require_approver(c, &ctx, now)?;
            } else {
                stepup::check_and_consume(c, &ctx.session_id, &msg, false, false, now)?;
            }
            // D105 (a), audit run 2: a ceremony completes only under the mode it was begun under.
            // A keyless begin took no step-up, so it must not become a keyed add (no delay, no
            // alert-and-cancel window) once another `key_add` made the account keyed; a keyed begin
            // must not start a keyless action. A row that doesn't say is refused the same way.
            // Checked before the expiry, so this session's ceremony that the applied `key_add`
            // ended gets the answer that names the cause.
            let own = crate::db::ceremonies::get(c, &id)?.is_some_and(|r| {
                r.kind == CeremonyKind::KeyAdd
                    && r.session_id == Some(ctx.session_id)
                    && r.account_id == Some(ctx.account_id)
            });
            if own && crate::db::ceremonies::begun_keyless(c, &id)? != Some(keyless) {
                return Err(if keyless {
                    crate::keyless::keyless_account()
                } else {
                    crate::keyless::keyed_account()
                });
            }
            let row = take_satisfied(c, &id, CeremonyKind::KeyAdd, now)?;
            if row.session_id != Some(ctx.session_id) || row.account_id != Some(ctx.account_id) {
                return Err(ApiError::not_found());
            }
            let pending = PendingKey::read(
                row.attestation_result
                    .as_deref()
                    .ok_or_else(ApiError::internal)?,
            )?;
            if allowed_origin.as_deref() != Some(pending.origin.as_str()) {
                return Err(Reason::WrongOrigin.to_error());
            }
            let credential_id = pending.credential_id().to_vec();
            if store::credential_exists(c, &credential_id)? {
                return Err(Reason::ExcludedCredential.to_error());
            }
            let bound = !keyless && row.purpose.as_deref() == Some(StepUpPurpose::KeyAdd.name());
            let evidence = if bound {
                Some(consume_bound_stepup(
                    c,
                    &st,
                    &ctx,
                    &id,
                    &credential_id,
                    pending.registration.as_ref(),
                    now,
                )?)
            } else {
                None
            };
            let key = CredentialRow {
                credential_id,
                account_id: ctx.account_id,
                credential: crate::webauthn::write_passkey(&pending.passkey)?,
                aaguid: pending.aaguid,
                model: pending.model.clone(),
                nickname: nickname.clone(),
                created_at: now,
                last_used_at: None,
                created_origin: pending.origin.clone(),
                sign_count: 0,
            };
            if keyless {
                // The action starts first: its start settles the account (IP-9 review M1), and a
                // settle drops inactive credentials no open `key_add` points at yet. With a delay
                // of 0 it is settled (applied) only after the credential is stored, below.
                let row = crate::keyless::actions::start_unsettled(
                    c,
                    &ctx,
                    &st.config.policy,
                    st.rng.as_ref(),
                    now,
                    crate::keyless::actions::Start {
                        kind: crate::db::actions::Kind::KeyAdd,
                        target: Some(key.credential_id.clone()),
                        params: json!({
                            "credential_fingerprint": crate::routes::signup_webauthn::wire::credential_fingerprint_text(&key.credential_id),
                            "model": key.model,
                            "nickname": key.nickname,
                            "aaguid": Uuid::from_bytes(key.aaguid).hyphenated().to_string(),
                            "target_name": key.nickname,
                            // D88 (orchestrator decision (C) 2026-11-26): which public key the
                            // applied action vouches for (SHA-256 of its SEC1 point).
                            "public_key_sha256": cose_public_key(&key)
                                .as_deref()
                                .and_then(pvault_core::policy::keys::public_key_sha256)
                                .map(|h| encode_b64url(&h)),
                        }),
                        claim: false,
                        peer: (&ctx.node.node_stable_id, &ctx.node.node_name),
                    },
                )?;
                store::insert_credential(c, &key)?;
                store::set_mds_fields(
                    c,
                    &key.credential_id,
                    pending.cert_level.as_deref(),
                    pending.mds_no,
                )?;
                // Stored inactive; the delayed `key_add` activates it at `not_before` (crypto §26.6).
                store::set_inactive(c, &key.credential_id)?;
                let row =
                    crate::keyless::actions::settle_if_due(c, &st.config.policy, row, now)?;
                return Ok(Err(crate::routes::keyless::action_json(c, &row)?));
            }
            store::insert_credential(c, &key)?;
            store::set_mds_fields(
                c,
                &key.credential_id,
                pending.cert_level.as_deref(),
                pending.mds_no,
            )?;
            let count = store::count_credentials(c, &ctx.account_id)?;
            let state_now = accounts::state(c, &ctx.account_id)?;
            let activated = state_now == Some(AccountState::NeedsSecurityKeys) && count >= min_keys;
            if activated {
                accounts::set_state(c, &ctx.account_id, AccountState::Active)?;
            }
            audit::record(
                c,
                now,
                &AuditEntry::new("key_added", Outcome::Ok)
                    .account(ctx.account_id)
                    .device(ctx.device_id)
                    .session(ctx.session_id)
                    .node(&ctx.node)
                    .origin(&key.created_origin)
                    .credential(&key.credential_id)
                    .detail(json!({
                        "model": key.model,
                        "count": count,
                        "account_activated": activated,
                    })),
            )?;
            events::record(
                c,
                &ctx.account_id,
                now,
                "key_added",
                &json!({
                    "credential_id": encode_b64url(&key.credential_id),
                    "nickname": key.nickname,
                    "model": key.model,
                }),
            )?;
            let by = crate::db::devices::get(c, &ctx.device_id)?.map(|r| r.name);
            enqueue_alert_note(
                c,
                now,
                Alert::KeyAdded,
                by.as_deref(),
                Some(&ctx.node.node_name),
                Some(&format!(
                    "Key: {} ({}).",
                    clean_name(&key.nickname),
                    key.model
                )),
            )?;
            let mut out = key_json_mds(&key, store::mds_fields(c, &key.credential_id)?);
            if let (Some(Some(e)), Some(o)) = (evidence, out.as_object_mut()) {
                o.insert("event_id".into(), json!(encode_b64url(&e)));
            }
            Ok(Ok(out))
        })
        .await?;
    Ok(match out {
        Ok(v) => ApiJson(v).into_response(),
        Err(action) => crate::routes::keyless::started(action),
    })
}

/// The bound key add's step-up (D88, crypto §8.2): the session's record must be a `key_add` for
/// target = SHA-256(the ceremony's challenge ‖ the registration's `authData`), within the validity
/// window; it is recorded as the
/// key's `key_add` evidence (with the registration) and consumed. Anything else → `403
/// stepup_required`. Returns the event id (`None` if the record carries no assertion).
fn consume_bound_stepup(
    c: &rusqlite::Connection,
    st: &AppState,
    ctx: &SessionCtx,
    ceremony_id: &[u8; 16],
    credential_id: &[u8],
    registration: Option<&Value>,
    now: i64,
) -> ApiResult<Option<[u8; 16]>> {
    let refuse = || ApiError::stepup_required(StepUpPurpose::KeyAdd.name());
    let options: Value = store::get_options(c, ceremony_id)?
        .as_deref()
        .and_then(|o| serde_json::from_str(o).ok())
        .ok_or_else(ApiError::internal)?;
    let challenge = options
        .get("publicKey")
        .unwrap_or(&options)
        .get("challenge")
        .and_then(Value::as_str)
        .and_then(|c| decode_b64url(c).ok())
        .ok_or_else(ApiError::internal)?;
    let registration = registration.ok_or_else(ApiError::internal)?;
    let auth = registration
        .get("attestation_object")
        .and_then(Value::as_str)
        .and_then(|a| decode_b64url(a).ok())
        .and_then(|a| pvault_core::policy::keys::attestation_auth_data(&a))
        .ok_or_else(ApiError::internal)?;
    let target = pvault_core::policy::keys::key_add_target(&challenge, &auth);
    let record = stepup::current(c, &ctx.session_id)?.ok_or_else(refuse)?;
    let age = now.saturating_sub(i64::try_from(record.at_ms).unwrap_or(i64::MAX));
    if record.session_id != ctx.session_id
        || record.purpose != StepUpPurpose::KeyAdd
        || record.target != OpTarget::ParamsHash(target)
        || !(0..=crate::policy::runtime::stepup_validity_ms()).contains(&age)
    {
        return Err(refuse());
    }
    let event_id = crate::rng::random_array::<16>(st.rng.as_ref())?;
    let recorded = crate::db::evidence::record_from_session_with(
        c,
        event_id,
        &ctx.account_id,
        &ctx.session_id,
        &ctx.device_id,
        crate::db::evidence::EvidenceKind::KeyAdd,
        StepUpPurpose::KeyAdd.name(),
        Some(credential_id),
        Some(registration),
        now,
    )?;
    // A record without its assertion can't become evidence: refused, so the key is never added
    // unprovable (the transaction rolls back, nothing is consumed).
    if recorded.is_none() {
        return Err(refuse());
    }
    crate::db::sessions::clear_stepup(c, &ctx.session_id)?;
    Ok(recorded)
}

// --- row 22 -----------------------------------------------------------------------------------------

/// Row 22 body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPatchReq {
    /// New label (1–64 characters).
    pub nickname: String,
}

/// Row 22: `PATCH /v1/security-keys/{cred} {nickname}` → the key. Unknown or another account's →
/// 404. Audit `key_renamed`.
pub async fn key_patch(
    a: Authed<NativeOnly>,
    State(state): State<AppState>,
    ApiPath(cred): ApiPath<String>,
    ApiJson(req): ApiJson<KeyPatchReq>,
) -> ApiResult<ApiJson<Value>> {
    let ctx = a.0;
    require_mp(&ctx)?;
    let cred = parse_credential_id(&cred)?;
    let nickname = validate_label(&req.nickname, "nickname")?;
    let now = state.now();
    let out = state
        .db
        .write(move |c| {
            if !store::set_nickname(c, &ctx.account_id, &cred, &nickname)? {
                return Err(ApiError::not_found());
            }
            let key =
                store::get_credential(c, &ctx.account_id, &cred)?.ok_or_else(ApiError::internal)?;
            audit::record(
                c,
                now,
                &AuditEntry::new("key_renamed", Outcome::Ok)
                    .account(ctx.account_id)
                    .device(ctx.device_id)
                    .session(ctx.session_id)
                    .node(&ctx.node)
                    .credential(&cred),
            )?;
            Ok(key_json_mds(
                &key,
                store::mds_fields(c, &key.credential_id)?,
            ))
        })
        .await?;
    Ok(ApiJson(out))
}

// --- row 23 -----------------------------------------------------------------------------------------

/// Row 23 body. §4.11 sends the credential id in the path (it is the device-op target); the §8
/// table also lists it in the body, so it is accepted there and must then equal the path.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyDeleteReq {
    /// Optional copy of the path's credential id.
    #[serde(default)]
    pub credential_id: Option<B64Bytes>,
    /// `AuthKey`.
    pub auth_key: WireKey32,
}

/// Row 23: `DELETE /v1/security-keys/{cred} {auth_key}` + device-op `0x04` (target = `cred`) +
/// step-up `key_remove` made with **another** key → `200 {event_id}` (the `key_remove` evidence
/// event, IP-9 weakness 3, D97; `204` when the step-up record carries no assertion to keep).
///
/// Order: device-op signature → `AuthKey` → one transaction: the step-up (purpose `key_remove`,
/// target exactly `cred`, not satisfied by `cred` itself; `403 stepup_required`), the key exists in the
/// account (404), and at least 2 keys remain for an `active` account (`409 min_security_keys`); then
/// delete, audit `key_removed`, account event, Pushover. A failure rolls back, so the step-up isn't
/// spent (nor the evidence event kept).
pub async fn key_delete(
    a: Authed<NativeOnly>,
    State(state): State<AppState>,
    headers: http::HeaderMap,
    op: DeviceOp<SecurityKeyDeleteOp, KeyDeleteReq>,
) -> ApiResult<axum::response::Response> {
    use axum::response::IntoResponse;
    let client_refuses = crate::keyless::register::client_refuses_keyless(&headers);
    let policy = state.config.policy.clone();
    let ctx = a.0;
    require_mp(&ctx)?;
    let DeviceOp { msg, body, .. } = op;
    let OpTarget::Credential(cred) = msg.target().clone() else {
        return Err(ApiError::internal());
    };
    if body.credential_id.as_ref().is_some_and(|b| b.0 != cred) {
        return Err(field_error("credential_id"));
    }
    check_auth_key(&state, &ctx, body.auth_key).await?;
    let now = state.now();
    let min_keys = state.config.policy.keyed_min_keys();
    let event_id = crate::rng::random_array::<16>(state.rng.as_ref())?;
    let downgraded = state
        .db
        .write(move |c| {
            // TM-R17: the step-up must come from another registered key, except for the last key
            // (crypto §26.6: removing it with a step-up made by that same key is the downgrade).
            let made_with = sessions::get(c, &ctx.session_id)?.and_then(|s| s.stepup_credential);
            let last = store::count_credentials(c, &ctx.account_id)? == 1;
            if made_with.as_deref() == Some(cred.as_slice()) && !last {
                return Err(ApiError::stepup_required(StepUpPurpose::KeyRemove.name()));
            }
            let kind = if last && made_with.as_deref() == Some(cred.as_slice()) {
                crate::keyless::downgrade::check(c, &ctx, &policy, client_refuses)?;
                // api.md §19.4: the step-up assertion is kept as the downgrade's evidence.
                crate::db::evidence::EvidenceKind::KeylessDowngrade
            } else {
                // api.md §19.4 (IP-9 weakness 3, D97): a keyed removal keeps its step-up too, so
                // the other devices can check the signed key list's removal against it. If the
                // step-up check below fails, the transaction (and this event) rolls back.
                crate::db::evidence::EvidenceKind::KeyRemove
            };
            let recorded = crate::db::evidence::record_from_session(
                c,
                event_id,
                &ctx.account_id,
                &ctx.session_id,
                &ctx.device_id,
                kind,
                StepUpPurpose::KeyRemove.name(),
                Some(&cred),
                now,
            )?;
            stepup::check_and_consume(c, &ctx.session_id, &msg, false, false, now)?;
            let key = store::get_credential(c, &ctx.account_id, &cred)?
                .ok_or_else(ApiError::not_found)?;
            let count = store::count_credentials(c, &ctx.account_id)?;
            let state_now = accounts::state(c, &ctx.account_id)?;
            let downgrade = last && made_with.as_deref() == Some(cred.as_slice());
            if state_now == Some(AccountState::Active) && count - 1 < min_keys && !downgrade {
                return Err(ApiError::conflict(
                    "min_security_keys",
                    "At least two security keys must stay registered.",
                ));
            }
            store::delete_credential(c, &ctx.account_id, &cred)?;
            if downgrade {
                crate::keyless::downgrade::apply(c, &ctx, &policy, &event_id, now)?;
            }
            audit::record(
                c,
                now,
                &AuditEntry::new("key_removed", Outcome::Ok)
                    .account(ctx.account_id)
                    .device(ctx.device_id)
                    .session(ctx.session_id)
                    .node(&ctx.node)
                    .credential(&cred)
                    .detail(json!({ "model": key.model, "count": count - 1 })),
            )?;
            events::record(
                c,
                &ctx.account_id,
                now,
                "key_removed",
                &json!({
                    "credential_id": encode_b64url(&cred),
                    "nickname": key.nickname,
                }),
            )?;
            let by = crate::db::devices::get(c, &ctx.device_id)?.map(|r| r.name);
            enqueue_alert_note(
                c,
                now,
                Alert::KeyRemoved,
                by.as_deref(),
                Some(&ctx.node.node_name),
                Some(&format!(
                    "Key: {} ({}).",
                    clean_name(&key.nickname),
                    key.model
                )),
            )?;
            Ok(recorded)
        })
        .await?;
    // A removal with a kept step-up (the downgrade, or a keyed removal: api.md §19.4) answers
    // `200 {event_id}`; one without (a record set without a ceremony) `204`.
    Ok(match downgraded {
        Some(id) => ApiJson(json!({ "event_id": encode_b64url(&id) })).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}
