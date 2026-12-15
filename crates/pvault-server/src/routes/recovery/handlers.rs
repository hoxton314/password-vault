//! The three routes of api.md §4.12: `recover/start` (start and claim), `recover/finish`,
//! `recover/{id}/cancel`.
//!
//! Secrets: `RecoveryAuthKey` (old and new) and the new `AuthKey` arrive as [`WireKey32`] (zeroizing,
//! `Debug` redacted), are verified or hashed on the blocking pool and dropped; nothing secret is
//! stored except their Argon2id hashes, logged, audited or put in a Pushover text.

use std::sync::Arc;

use axum::extract::State;
use axum::response::Response;
use http::{HeaderMap, StatusCode};
use pvault_core::device::{DevicePublicKey, Purpose, SignAlg};
use pvault_core::encoding::{AccountId, DeviceId, encode_b64url};
use pvault_core::kdf::server::{AuthHashError, auth_hash, recovery_auth_hash};
use pvault_core::kdf::{AuthKey, KdfError, KdfParams, RecoveryAuthKey};
use pvault_core::keys::XWING_PK_LEN;
use pvault_core::manifest::{
    AccountManifest, AccountManifestKind, HeadBinding, HeadKeys, ManifestError, VaultVerifierState,
    VerifierState, check_account_head, verify_account_chain,
};
use pvault_core::rng::OsRng;
use pvault_core::sig::Ed25519PublicKey;
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value, json};

use super::lifecycle::{self, ended_error, fmt_utc, pending_error};
use super::store::{self, AccountReset, EndKind, RecoveryRow, RecoveryState};
use crate::auth::authkey::verify_recovery_auth_key;
use crate::auth::challenge;
use crate::auth::device_sig::{
    DeviceOp, DlParams, RecoveryCancelOp, check_session_devsig_blocked, consume_and_verify_dl,
    record_session_devsig_failure,
};
use crate::auth::session::{
    self, ACCOUNT_HWM_HEADER, Authed, IssuedSession, NewSession, SessionCtx, absolute_expiry,
};
use crate::auth::stepup::check_and_consume;
use crate::db::accounts::{self, AccountRow, AccountState};
use crate::db::audit::{self, AuditEntry, Outcome};
use crate::db::devices::{self, DeviceRow, RevokeReason};
use crate::db::sessions::{self, EndReason, SessionKind};
use crate::db::{ceremonies, events, manifests};
use crate::error::{ApiError, ApiResult};
use crate::gate::NodeIdentity;
use crate::http::encoding::{ApiJson, B64, B64Bytes, NoBody, WireKey32, json_response};
use crate::http::ratelimit;
use crate::http::role::{AnyRole, NativeOnly, Platform, Roles, require_platform};
use crate::rng::random_array;
use crate::routes::misc::push::{Alert, clean_name, enqueue_alert, enqueue_alert_note};
use crate::state::AppState;

/// Longest device name accepted at start, in characters.
// SPEC-DEVIATION: api.md §2 / data-model §5.4 give no limit for `device.name`; it ends up in
// Pushover texts and the device list, so it is bounded here (1–64 characters, no control characters).
pub const MAX_DEVICE_NAME_CHARS: usize = 64;

/// The `enrolled_origin` of a device created by `recover/finish` (no WebAuthn ceremony took place;
/// data-model `devices.enrolled_origin` is NOT NULL).
pub const RECOVERY_ORIGIN: &str = "(recovery)";

/// Refused second starts of one open recovery are alerted at the first, then at this count, 5× and
/// every further 10× within [`REFUSED_ALERT_WINDOW_MS`] ([`ratelimit::alert_due`]; api.md §4.12,
/// D105 (f)).
pub const ALERT_REFUSED_STARTS: i64 = 10;
/// The window of [`ALERT_REFUSED_STARTS`]: 24 h.
pub const REFUSED_ALERT_WINDOW_MS: i64 = 86_400_000;

// --- bodies ---------------------------------------------------------------------------------------

/// `device` of api.md §2.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeviceBody {
    device_id: DeviceId,
    name: String,
    platform: String,
    sign_alg: u8,
    sign_pk: B64Bytes,
}

/// `POST /v1/recover/start {account_id, recovery_auth_key, device, recovery_id?}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StartBody {
    account_id: AccountId,
    recovery_auth_key: WireKey32,
    device: DeviceBody,
    #[serde(default)]
    recovery_id: Option<B64<16>>,
    /// A row-71 attestation challenge the device made its key with (start only; D92 Q-A).
    #[serde(default)]
    attest_challenge: Option<B64<32>>,
}

/// `POST /v1/recover/finish` (api.md §4.12).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FinishBody {
    recovery_id: B64<16>,
    kdf_params: B64<29>,
    auth_key: WireKey32,
    bundle_kek: B64<105>,
    recovery_auth_key: WireKey32,
    bundle_recovery: B64<105>,
    account_manifest: B64Bytes,
    challenge: B64<32>,
    device_sig: B64<64>,
    /// Keyless recovery (api.md §19.1 row 30, crypto §26.8): the account stays `active` and keyless.
    #[serde(default)]
    keyless: bool,
    #[serde(default)]
    approval_key: Option<B64<65>>,
    #[serde(default)]
    approval_key_sig: Option<B64<64>>,
    #[serde(default)]
    approval_key_device_sig: Option<B64<64>>,
    #[serde(default)]
    attestation: Option<pvault_core::client::Attestation>,
}

/// The recovering device as declared and validated.
#[derive(Debug, Clone)]
struct NewDevice {
    device_id: DeviceId,
    name: String,
    platform: Platform,
    sign_alg: SignAlg,
    sign_pk: Vec<u8>,
}

/// Role first (api.md §4.16: `403 native_app_required` before any other check but the gate), then
/// `sign_alg`, the key (the core refuses non-canonical / small-order / compressed keys) and the name.
fn validate_device(d: DeviceBody) -> ApiResult<NewDevice> {
    let platform = require_platform(&d.platform, Roles::NATIVE)?;
    let sign_alg = SignAlg::from_code(d.sign_alg).map_err(|_| ApiError::bad_request())?;
    DevicePublicKey::from_bytes(sign_alg, &d.sign_pk.0).map_err(|_| ApiError::bad_request())?;
    let n = d.name.chars().count();
    if n == 0
        || n > MAX_DEVICE_NAME_CHARS
        || d.name.trim().is_empty()
        || d.name.chars().any(char::is_control)
    {
        return Err(ApiError::bad_request().with_details(json!({ "field": "device.name" })));
    }
    Ok(NewDevice {
        device_id: d.device_id,
        name: d.name,
        platform,
        sign_alg,
        sign_pk: d.sign_pk.0,
    })
}

/// `Pvault-Account-Hwm` (api.md §4.12): the claim returns the chain after it (default 0 = from seq 1).
fn parse_hwm(headers: &HeaderMap) -> ApiResult<i64> {
    let mut v = headers.get_all(ACCOUNT_HWM_HEADER).iter();
    match (v.next(), v.next()) {
        (None, _) => Ok(0),
        (Some(h), None) => h
            .to_str()
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|n| *n >= 0)
            .ok_or_else(|| {
                ApiError::bad_request().with_details(json!({ "header": ACCOUNT_HWM_HEADER }))
            }),
        _ => Err(ApiError::bad_request().with_details(json!({ "header": ACCOUNT_HWM_HEADER }))),
    }
}

/// A `recovery_failed` audit row (best effort: a failure to write it doesn't change the answer).
async fn audit_failure(
    state: &AppState,
    account_id: AccountId,
    device_id: DeviceId,
    node: &NodeIdentity,
    detail: Value,
) {
    let now = state.now();
    let entry = AuditEntry::new("recovery_failed", Outcome::Fail)
        .account(account_id)
        .device(device_id)
        .node(node)
        .detail(detail);
    if let Err(e) = state
        .db
        .write(move |c| audit::record(c, now, &entry).map(drop))
        .await
    {
        tracing::warn!(code = e.code, "recovery_failed audit row not written");
    }
}

// --- start / claim ----------------------------------------------------------------------------------

/// `POST /v1/recover/start` (row 29). Without `recovery_id`: **start** (202, nothing secret). With
/// it: **claim** (session `recovery`, `bundle_recovery`, chain, `recover` challenge).
///
/// Order: body → role of `device.platform` (`403 native_app_required`) → device fields → node blocked?
/// (`429`) → `RecoveryAuthKey` vs `RecoveryAuthHash` (dummy Argon2id for an unknown account; a
/// failure counts per node, 3 / 24 h then the node is blocked 24 h, high-priority Pushover at every
/// failure; `401 invalid_credentials`) → the state checks, in one transaction.
pub(super) async fn start(
    State(state): State<AppState>,
    node: NodeIdentity,
    headers: HeaderMap,
    ApiJson(body): ApiJson<StartBody>,
) -> ApiResult<Response> {
    let device = validate_device(body.device)?;
    state
        .config
        .policy
        .check_software_key(device.platform, device.sign_alg)?;
    let hwm = parse_hwm(&headers)?;
    let account_id = body.account_id;
    let claim = body.recovery_id.map(|r| r.0);
    let verified = {
        let rak: RecoveryAuthKey = body.recovery_auth_key.into_recovery_auth_key();
        verify_recovery_auth_key(&state, account_id, &node, &rak).await
    };
    if let Err(e) = verified {
        if e.code == "invalid_credentials" {
            let step = if claim.is_some() { "claim" } else { "start" };
            audit_failure(
                &state,
                account_id,
                device.device_id,
                &node,
                json!({ "reason": "recovery_auth_key", "step": step }),
            )
            .await;
        }
        return Err(e);
    }
    let attest = body.attest_challenge.map(|b| b.0);
    match claim {
        None => start_new(&state, account_id, device, node, attest).await,
        Some(_) if attest.is_some() => {
            Err(ApiError::bad_request().with_details(json!({ "field": "attest_challenge" })))
        }
        Some(rid) => claim_open(&state, account_id, device, node, rid, hwm).await,
    }
}

async fn start_new(
    state: &AppState,
    account_id: AccountId,
    device: NewDevice,
    node: NodeIdentity,
    attest: Option<[u8; 32]>,
) -> ApiResult<Response> {
    let now = state.now();
    let rng = state.rng.clone();
    let cool_down_ms = state.config.policy.recovery_cooldown_s * 1000;
    let claim_window_ms = state.config.policy.recovery_claim_window_s * 1000;
    // Spent whatever happens next (api row 71), in its own transaction.
    if let Some(ch) = attest {
        challenge::spend_attest(
            &state.db,
            now,
            ch,
            pvault_core::device::Purpose::Recover,
            account_id,
            device.device_id,
        )
        .await?;
    }
    let out = state
        .db
        .write(move |c| {
            let Some(acct) = accounts::get(c, &account_id)? else {
                return Ok(Err(ApiError::invalid_credentials()));
            };
            if let Some(open) = store::open_for_account(c, &account_id)? {
                let open = lifecycle::settle(c, open, acct.recovery_gen, now)?;
                if open.state.is_open() {
                    // Only a second start is locked while a recovery is open (api.md §4.12). It is
                    // still a kit holder trying, so each one is audited; the alert is banded per
                    // open recovery (D105 (f), audit run 2: a kit holder must not be able to bury
                    // later alerts under one push per request).
                    audit::record(
                        c,
                        now,
                        &AuditEntry::new("recovery_started", Outcome::Denied)
                            .account(account_id)
                            .device(device.device_id)
                            .node(&node)
                            .detail(json!({
                                "reason": "recovery_pending",
                                "recovery_id": encode_b64url(&open.recovery_id),
                            })),
                    )?;
                    let n = ratelimit::bump_alert(
                        c,
                        &ratelimit::keys::alert_recovery_refused(&open.recovery_id),
                        REFUSED_ALERT_WINDOW_MS,
                        now,
                    )?;
                    if n == 1 {
                        enqueue_alert(
                            c,
                            now,
                            Alert::RecoveryStartRefused,
                            Some(&device.name),
                            Some(&node.node_name),
                        )?;
                    } else if ratelimit::alert_due(n, ALERT_REFUSED_STARTS) {
                        enqueue_alert_note(
                            c,
                            now,
                            Alert::RecoveryStartRefused,
                            Some(&device.name),
                            Some(&node.node_name),
                            Some(&format!("Count: {n} in 24 hours.")),
                        )?;
                    }
                    return Ok(Err(pending_error(&open)));
                }
            }
            if store::device_id_in_use(c, &device.device_id)? {
                return Ok(Err(
                    ApiError::bad_request().with_details(json!({ "reason": "device_id_in_use" }))
                ));
            }
            let recovery_id = random_array::<16>(rng.as_ref())?;
            let not_before = now + cool_down_ms;
            let claim_until = not_before + claim_window_ms;
            store::insert(
                c,
                &RecoveryRow {
                    recovery_id,
                    account_id,
                    state: RecoveryState::Pending,
                    started_at: now,
                    not_before,
                    claim_until,
                    recovery_gen: acct.recovery_gen,
                    device_id: device.device_id,
                    device_name: device.name.clone(),
                    platform: device.platform,
                    sign_alg: device.sign_alg,
                    sign_pk: device.sign_pk.clone(),
                    started_node: node.node_stable_id.clone(),
                    started_node_name: node.node_name.clone(),
                    claimed_at: None,
                    finished_at: None,
                    ended_at: None,
                    ended_by_device: None,
                    reminder_sent_at: None,
                    attest_challenge: attest,
                },
            )?;
            // crypto §26.3.2 (D83 Q1): fixed now from the account's mode, never changed later.
            let keyless = crate::keyless::mode(c, &account_id)? == crate::keyless::Mode::Keyless;
            c.execute(
                "UPDATE recoveries SET cancellable = ?2 WHERE recovery_id = ?1",
                rusqlite::params![&recovery_id[..], i64::from(!keyless)],
            )?;
            let rid = encode_b64url(&recovery_id);
            events::record(
                c,
                &account_id,
                now,
                "recovery_started",
                &json!({
                    "recovery_id": rid,
                    "not_before": not_before,
                    "claim_until": claim_until,
                    "node_name": node.node_name,
                    "device_name": device.name,
                    "platform": device.platform.as_str(),
                }),
            )?;
            audit::record(
                c,
                now,
                &AuditEntry::new("recovery_started", Outcome::Ok)
                    .account(account_id)
                    .device(device.device_id)
                    .node(&node)
                    .detail(json!({
                        "recovery_id": rid,
                        "not_before": not_before,
                        "claim_until": claim_until,
                        "platform": device.platform.as_str(),
                    })),
            )?;
            enqueue_alert_note(
                c,
                now,
                Alert::RecoveryStarted,
                Some(&device.name),
                Some(&node.node_name),
                Some(&format!(
                    "It completes after {} unless cancelled.",
                    fmt_utc(not_before)
                )),
            )?;
            Ok(Ok(json!({
                "recovery_id": rid,
                "not_before": not_before,
                "claim_until": claim_until,
            })))
        })
        .await?;
    Ok(json_response(StatusCode::ACCEPTED, &out?))
}

/// What a successful claim returns (built inside the transaction).
struct Claimed {
    session: IssuedSession,
    body: Value,
}

async fn claim_open(
    state: &AppState,
    account_id: AccountId,
    device: NewDevice,
    node: NodeIdentity,
    rid: [u8; 16],
    hwm: i64,
) -> ApiResult<Response> {
    let now = state.now();
    let rng = state.rng.clone();
    let binding = state.config.policy.peer_binding;
    let out = state
        .db
        .write(move |c| {
            let Some(acct) = accounts::get(c, &account_id)? else {
                return Ok(Err(ApiError::invalid_credentials()));
            };
            let Some(row) = store::get(c, &account_id, &rid)? else {
                return Ok(Err(ApiError::not_found()));
            };
            let row = lifecycle::settle(c, row, acct.recovery_gen, now)?;
            if !row.state.is_open() {
                return Ok(Err(ended_error(&row)));
            }
            // Another device (id, algorithm or key) → `409 recovery_pending`, as before `not_before`.
            if row.device_id != device.device_id
                || row.sign_alg != device.sign_alg
                || row.sign_pk != device.sign_pk
                || now < row.not_before
            {
                return Ok(Err(pending_error(&row)));
            }
            store::set_claimed(c, &rid, now)?;
            // A repeated claim replaces the earlier recovery session (one live session per recovery).
            store::end_recovery_sessions(c, &account_id, &row.device_id, now, EndReason::Expired)?;
            let session = session::create(
                c,
                rng.as_ref(),
                now,
                &NewSession {
                    account_id,
                    device_id: row.device_id,
                    kind: SessionKind::Recovery,
                    node_stable_id: node.session_key(binding),
                    absolute_expires_at: absolute_expiry(SessionKind::Recovery, now, now, 0),
                    account_state: acct.state,
                },
            )?;
            let ch = challenge::issue(
                c,
                rng.as_ref(),
                now,
                &account_id,
                &row.device_id,
                Purpose::Recover,
            )?;
            let chain: Vec<String> = manifests::account_chain_after(c, &account_id, hwm)?
                .into_iter()
                .map(|m| encode_b64url(&m.manifest))
                .collect();
            let head_seq = manifests::account_head(c, &account_id)?.map_or(0, |h| h.seq);
            let rid_b64 = encode_b64url(&rid);
            events::record(
                c,
                &account_id,
                now,
                "recovery_claimed",
                &json!({ "recovery_id": rid_b64 }),
            )?;
            audit::record(
                c,
                now,
                &AuditEntry::new("recovery_claimed", Outcome::Ok)
                    .account(account_id)
                    .device(row.device_id)
                    .session(session.session_id)
                    .node(&node)
                    .detail(json!({ "recovery_id": rid_b64, "repeat": row.claimed_at.is_some() })),
            )?;
            enqueue_alert_note(
                c,
                now,
                Alert::RecoveryClaimed,
                Some(&row.device_name),
                Some(&node.node_name),
                Some(&format!(
                    "Started from {}; it can be completed until {} unless cancelled.",
                    clean_name(&row.started_node_name),
                    fmt_utc(row.claim_until)
                )),
            )?;
            Ok(Ok(Claimed {
                session,
                body: json!({
                    "recovery_id": rid_b64,
                    "bundle_recovery": encode_b64url(&acct.bundle_recovery),
                    "recovery_gen": acct.recovery_gen,
                    "user_key_epoch": acct.user_key_epoch,
                    "head_seq": head_seq,
                    "chain": chain,
                    "challenge": encode_b64url(&ch.challenge),
                    "challenge_expires_at": ch.expires_at,
                    "claim_until": row.claim_until,
                }),
            }))
        })
        .await?;
    let Claimed { session, body } = out?;
    Ok(session.into_response_with(body))
}

// --- finish -----------------------------------------------------------------------------------------

/// The parts of a finish request every check needs (no secrets).
struct FinishInput {
    recovery_id: [u8; 16],
    kdf: KdfParams,
    manifest: AccountManifest,
    bundle_kek: [u8; 105],
    bundle_recovery: [u8; 105],
}

/// The checks of `recover/finish` that read state, run twice: before the challenge is burnt (so a
/// malformed request doesn't cost the client its challenge) and again in the commit transaction.
/// The outer `Err` is a database error, the inner one the answer. `403 restore_pending` first; then
/// settles the row (a `superseded`, `cancelled` or `expired` row is ended: `409 recovery_cancelled`).
fn finish_checks(
    c: &Connection,
    ctx: &SessionCtx,
    input: &FinishInput,
    now: i64,
) -> ApiResult<Result<(AccountRow, RecoveryRow, u64), ApiError>> {
    // Nothing is written on top of an unacknowledged restore (api.md §5.2a, crypto §5.5): the finish
    // writes an account manifest, like every other chain write (same answer as the sync routes).
    if crate::db::meta::restore_pending(c)?.is_some() {
        return Ok(Err(
            ApiError::forbidden().with_details(json!({ "reason": "restore_pending" }))
        ));
    }
    let acct = accounts::get(c, &ctx.account_id)?.ok_or_else(ApiError::internal)?;
    let Some(row) = store::get(c, &ctx.account_id, &input.recovery_id)? else {
        return Ok(Err(ApiError::not_found()));
    };
    if row.device_id != ctx.device_id {
        // Another device's recovery: not this session's to finish.
        return Ok(Err(ApiError::not_found()));
    }
    let row = lifecycle::settle(c, row, acct.recovery_gen, now)?;
    match row.state {
        RecoveryState::Claimed => {}
        RecoveryState::Pending => return Ok(Err(pending_error(&row))),
        _ => return Ok(Err(ended_error(&row))),
    }
    if store::device_id_in_use(c, &row.device_id)? {
        return Ok(Err(
            ApiError::bad_request().with_details(json!({ "reason": "device_id_in_use" }))
        ));
    }
    match check_finish_manifest(c, &acct, &row.device_id, input)? {
        Ok(seq) => Ok(Ok((acct, row, seq))),
        Err(e) => Ok(Err(e)),
    }
}

/// api.md §4.12 `recover/finish`: the `AccountManifest` is head + 1, chained, signed by the account's
/// `user_ed25519_pk` (core `verify_account_chain` from a verifier state built from the stored head
/// and epoch keys), kind 0x00, same keys and epoch, the new `kdf_params`, `recovery_gen + 1`,
/// `bundle_*_hash` of the uploaded blobs (core `check_account_head`), the vault list unchanged and the
/// recovering device as writer. Returns the new seq. `409 manifest_conflict` if it doesn't build on
/// the current head; `422 manifest_invalid` otherwise.
fn check_finish_manifest(
    c: &Connection,
    acct: &AccountRow,
    writer: &DeviceId,
    input: &FinishInput,
) -> ApiResult<Result<u64, ApiError>> {
    let head_row = manifests::account_head(c, &acct.account_id)?.ok_or_else(ApiError::internal)?;
    let head = AccountManifest::decode(&head_row.manifest).map_err(|_| {
        tracing::error!("stored account head does not decode");
        ApiError::internal()
    })?;
    let hb = head.body();
    let m = &input.manifest;
    let b = m.body();
    let conflict = || ApiError::manifest_conflict(head_row.seq);
    let invalid =
        |why: &'static str| ApiError::manifest_invalid().with_details(json!({ "reason": why }));
    if b.account_id != acct.account_id {
        return Ok(Err(invalid("account")));
    }
    if Some(b.seq) != hb.seq.checked_add(1) {
        return Ok(Err(conflict()));
    }
    let mut st = VerifierState::new(acct.account_id);
    st.account = Some(head.point());
    st.current_epoch = Some(hb.user_key_epoch);
    st.recovery_gen = Some(hb.recovery_gen);
    st.epoch_keys = store::epoch_keys(c, &acct.account_id)?
        .into_iter()
        .collect();
    st.vaults = hb
        .vaults
        .iter()
        .map(|v| {
            (
                v.vault_id,
                VaultVerifierState {
                    checkpoint: v.checkpoint,
                    ..VaultVerifierState::default()
                },
            )
        })
        .collect();
    match verify_account_chain(&st, &[m.bytes()], m.bytes()) {
        Ok(_) => {}
        Err(ManifestError::Fork | ManifestError::Rollback | ManifestError::ChainGap) => {
            return Ok(Err(conflict()));
        }
        Err(e) => {
            return Ok(Err(
                ApiError::manifest_invalid().with_details(json!({ "reason": e.code() }))
            ));
        }
    }
    if b.kind != AccountManifestKind::Normal {
        return Ok(Err(invalid("kind")));
    }
    if i64::from(b.user_key_epoch) != acct.user_key_epoch || b.user_key_epoch != hb.user_key_epoch {
        return Ok(Err(invalid("user_key_epoch")));
    }
    if Some(i64::from(b.recovery_gen)) != acct.recovery_gen.checked_add(1) {
        return Ok(Err(invalid("recovery_gen")));
    }
    if b.kdf_params != input.kdf.to_bytes() {
        return Ok(Err(invalid("kdf_params")));
    }
    if b.vaults != hb.vaults {
        return Ok(Err(invalid("vaults")));
    }
    if b.writer_device_id != *writer {
        return Ok(Err(invalid("writer_device_id")));
    }
    let kem: &[u8; XWING_PK_LEN] = acct
        .user_kem_pk
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::internal())?;
    let ed =
        Ed25519PublicKey::from_bytes(&acct.user_ed25519_pk).map_err(|_| ApiError::internal())?;
    if check_account_head(
        m,
        &HeadBinding {
            bundle_kek: Some(&input.bundle_kek),
            bundle_recovery: Some(&input.bundle_recovery),
            public_keys: HeadKeys {
                user_kem_pk: kem,
                user_ed25519_pk: ed,
            },
            kdf_params: Some(&input.kdf),
        },
    )
    .is_err()
    {
        return Ok(Err(invalid("head_binding")));
    }
    Ok(Ok(b.seq))
}

/// Argon2id for the new `AuthHash` and `RecoveryAuthHash` (crypto §2.4, §7.1), on the blocking pool,
/// outside any transaction, under the KDF semaphore. The keys are moved in and dropped there.
async fn hash_new_keys(
    state: &AppState,
    auth_key: AuthKey,
    recovery_auth_key: RecoveryAuthKey,
) -> ApiResult<(String, String)> {
    let _permit = state
        .kdf_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::unavailable())?;
    let r = tokio::task::spawn_blocking(move || {
        let a = auth_hash(&auth_key, &mut OsRng)?;
        let r = recovery_auth_hash(&recovery_auth_key, &mut OsRng)?;
        Ok::<_, AuthHashError>((a, r))
    })
    .await
    .map_err(|_| ApiError::internal())?;
    r.map_err(|e| match e {
        AuthHashError::OutOfMemory => ApiError::unavailable(),
        _ => ApiError::internal(),
    })
}

/// `POST /v1/recover/finish` (row 30): `recovery` session of a native device + the new `AuthKey` +
/// a device-login signature (purpose `recover`, `SHA-256(auth_key)` of this body), all in one
/// transaction (api.md §4.12).
///
/// Order: session (`recovery` kind only) → body → `kdf_params` format and floor (`422
/// kdf_below_floor`) → manifest decodes → state + manifest checks (no challenge burnt yet) → device
/// blocked? → challenge consumed + signature (`401 signature_invalid`, counted per device) → Argon2id
/// ×2 → the commit transaction re-runs the checks and applies everything.
pub(super) async fn finish(
    State(state): State<AppState>,
    a: Authed<NativeOnly>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<FinishBody>,
) -> ApiResult<Response> {
    a.require_kind(&[SessionKind::Recovery])?;
    let ctx = a.0;
    let kdf = KdfParams::from_bytes(&body.kdf_params.0).map_err(|_| ApiError::bad_request())?;
    match kdf.check_bounds() {
        Ok(()) => {}
        Err(KdfError::BelowFloor) => return Err(ApiError::kdf_below_floor()),
        Err(_) => {
            return Err(ApiError::bad_request().with_details(json!({ "field": "kdf_params" })));
        }
    }
    let manifest = AccountManifest::decode(&body.account_manifest.0)
        .map_err(|_| ApiError::manifest_invalid().with_details(json!({ "reason": "decode" })))?;
    let input = Arc::new(FinishInput {
        recovery_id: body.recovery_id.0,
        kdf,
        manifest,
        bundle_kek: body.bundle_kek.0,
        bundle_recovery: body.bundle_recovery.0,
    });
    // Keyless finish (api.md §19.1 row 30): server and client allow it, hardware key, approval key.
    let keyless_reg = if body.keyless {
        if !state.config.policy.keyless_allowed() {
            return Err(ApiError::min_security_keys());
        }
        if crate::keyless::register::client_refuses_keyless(&headers) {
            return Err(ApiError::client_policy());
        }
        // The device key's Android chain carries the row-71 challenge `start` took (the key was
        // fixed there); without one, the claim's `recover` challenge (D92 Q-A).
        let (acct, rid) = (ctx.account_id, body.recovery_id.0);
        let start_ch = state
            .db
            .read(move |c| Ok(store::get(c, &acct, &rid)?.and_then(|r| r.attest_challenge)))
            .await?;
        Some(
            crate::keyless::register::Registration::check(
                &state,
                &crate::keyless::register::Fields {
                    approval_key: body.approval_key.as_ref().map(|b| b.0),
                    approval_key_sig: body.approval_key_sig.as_ref().map(|b| b.0),
                    approval_key_device_sig: body.approval_key_device_sig.as_ref().map(|b| b.0),
                    attestation: body.attestation.clone(),
                },
                ctx.account_id,
                ctx.device_id,
                ctx.platform,
                ctx.sign_alg,
                &ctx.sign_pk,
                body.challenge.0,
                start_ch.unwrap_or(body.challenge.0),
            )
            .await?,
        )
    } else {
        None
    };
    let auth_key = body.auth_key.into_auth_key();
    let new_rak = body.recovery_auth_key.into_recovery_auth_key();

    // 1. State and manifest, before the challenge is burnt.
    {
        let (ctx, input, now) = (ctx.clone(), input.clone(), state.now());
        state
            .db
            .write(move |c| Ok(finish_checks(c, &ctx, &input, now)?.map(drop)))
            .await??;
    }

    // 2. Device-login signature (purpose `recover`, bound to the new `AuthKey`).
    {
        let pk = ctx.public_key()?;
        let (ctx2, now) = (ctx.clone(), state.now());
        let (challenge, sig) = (body.challenge.0, body.device_sig.0);
        let ak = auth_key.clone_secret();
        let r = state
            .db
            .write_always(move |c| {
                check_session_devsig_blocked(c, &ctx2.session_id, now)?;
                let ok = consume_and_verify_dl(
                    c,
                    now,
                    &DlParams {
                        purpose: Purpose::Recover,
                        account_id: ctx2.account_id,
                        device_id: ctx2.device_id,
                        sign_alg: ctx2.sign_alg,
                        public_key: &pk,
                        auth_key: Some(&ak),
                    },
                    &challenge,
                    &sig,
                )?;
                if ok.is_err() {
                    record_session_devsig_failure(c, &ctx2.session_id, now)?;
                    return Err(ApiError::signature_invalid());
                }
                Ok(())
            })
            .await;
        if let Err(e) = r {
            if e.code == "signature_invalid" {
                audit_failure(
                    &state,
                    ctx.account_id,
                    ctx.device_id,
                    &ctx.node,
                    json!({ "reason": "device_sig", "step": "finish" }),
                )
                .await;
            }
            return Err(e);
        }
    }

    // 3. The new hashes.
    let (new_auth_hash, new_recovery_hash) = hash_new_keys(&state, auth_key, new_rak).await?;

    // 4. Commit.
    let now = state.now();
    let rng = state.rng.clone();
    let ctx2 = ctx.clone();
    let binding = state.config.policy.peer_binding;
    let ceiling = state.config.policy.mp_max_age_s;
    let st = state.clone();
    let final_state = if keyless_reg.is_some() {
        AccountState::Active
    } else {
        AccountState::NeedsSecurityKeys
    };
    let out = state
        .db
        .write(move |c| {
            let (acct, row, seq) = match finish_checks(c, &ctx2, &input, now)? {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            let account_id = acct.account_id;
            let new_device = row.device_id;
            let seq_i = i64::try_from(seq).map_err(|_| ApiError::internal())?;
            let m = &input.manifest;
            manifests::insert_account_manifest(
                c,
                &account_id,
                seq_i,
                AccountManifestKind::Normal.to_byte(),
                acct.user_key_epoch,
                m.bytes(),
                m.hash(),
                &new_device,
                now,
            )?;
            store::reset_account(
                c,
                &account_id,
                &AccountReset {
                    kdf_params: &input.kdf.to_bytes(),
                    auth_hash: &new_auth_hash,
                    recovery_auth_hash: &new_recovery_hash,
                    recovery_gen: acct.recovery_gen + 1,
                    bundle_kek: &input.bundle_kek,
                    bundle_recovery: &input.bundle_recovery,
                },
                now,
            )?;
            let keys_removed = store::delete_webauthn_credentials(c, &account_id)?;
            let mut revoked = 0usize;
            for d in devices::list(c, &account_id)? {
                if !d.is_revoked() {
                    devices::revoke(
                        c,
                        &d.device_id,
                        now,
                        Some(&new_device),
                        RevokeReason::Recovery,
                    )?;
                    revoked += 1;
                }
            }
            sessions::end_for_account_except(c, &account_id, None, now, EndReason::Recovery)?;
            ceremonies::delete_for_account(c, &account_id)?;
            devices::insert(
                c,
                &DeviceRow {
                    device_id: new_device,
                    account_id,
                    name: row.device_name.clone(),
                    platform: row.platform,
                    sign_alg: row.sign_alg,
                    sign_pk: row.sign_pk.clone(),
                    quick_unlock: devices::quick_unlock_for(row.platform, row.sign_alg),
                    enrolled_at: now,
                    enrolled_with_credential: None,
                    enrolled_node: ctx2.node.node_stable_id.clone(),
                    last_seen_at: Some(now),
                    last_seen_node: Some(ctx2.node.node_stable_id.clone()),
                    last_mp_login_at: Some(now),
                    boot_marker: None,
                    revoked_at: None,
                    revoked_by: None,
                    revoke_reason: None,
                    enrolled_origin: RECOVERY_ORIGIN.to_owned(),
                },
            )?;
            store::set_finished(c, &row.recovery_id, now)?;
            // A finished recovery supersedes every open delayed action (crypto §26.3, §26.8).
            crate::keyless::actions::supersede_all(c, &account_id, now)?;
            match &keyless_reg {
                Some(reg) => {
                    reg.apply(c, &st, now)?;
                    crate::keyless::set_mode(
                        c,
                        &account_id,
                        crate::keyless::Mode::Keyless,
                        Some(st.config.policy.keyless_delay_default_s),
                    )?;
                    c.execute(
                        "UPDATE accounts SET state = 'active' WHERE account_id = ?1",
                        [&account_id.as_bytes()[..]],
                    )?;
                }
                None => {
                    crate::keyless::set_mode(c, &account_id, crate::keyless::Mode::Keyed, None)?
                }
            }
            let issued = session::create(
                c,
                rng.as_ref(),
                now,
                &NewSession {
                    account_id,
                    device_id: new_device,
                    kind: SessionKind::Mp,
                    node_stable_id: ctx2.node.session_key(binding),
                    absolute_expires_at: absolute_expiry(
                        SessionKind::Mp,
                        now,
                        now,
                        acct.mp_max_age_s.min(ceiling),
                    ),
                    account_state: final_state,
                },
            )?;
            let rid = encode_b64url(&row.recovery_id);
            events::record(
                c,
                &account_id,
                now,
                "recovery_finished",
                &json!({
                    "recovery_id": rid,
                    "device_name": row.device_name,
                    "node_name": ctx2.node.node_name,
                    "head_seq": seq,
                }),
            )?;
            audit::record(
                c,
                now,
                &AuditEntry::new("recovery_finished", Outcome::Ok)
                    .account(account_id)
                    .device(new_device)
                    .session(issued.session_id)
                    .node(&ctx2.node)
                    .detail(json!({
                        "recovery_id": rid,
                        "head_seq": seq,
                        "devices_revoked": revoked,
                        "security_keys_removed": keys_removed,
                    })),
            )?;
            enqueue_alert_note(
                c,
                now,
                Alert::RecoveryFinished,
                Some(&row.device_name),
                Some(&ctx2.node.node_name),
                Some("All devices and security keys were removed."),
            )?;
            Ok(Ok((issued, rid, seq)))
        })
        .await?;
    let (issued, rid, seq) = out?;
    Ok(issued.into_response_with(json!({
        "recovery_id": rid,
        "account_state": final_state.as_str(),
        "head_seq": seq,
    })))
}

// --- cancel -----------------------------------------------------------------------------------------

/// `POST /v1/recover/{id}/cancel` (row 31): any enrolled device's `mp`/`unlock`/`web` session
/// (roles N, E, V, api.md §4.16) + device-op `0x0A` (`target` = `recovery_id`, from the path) +
/// step-up `recover_cancel` for exactly that `recovery_id` (D42), consumed in the cancelling
/// transaction. Allowed while `pending` or `claimed`; ends the recovering device's `recovery`
/// sessions. `204`.
pub(super) async fn cancel(
    State(state): State<AppState>,
    a: Authed<AnyRole>,
    op: DeviceOp<RecoveryCancelOp, NoBody>,
) -> ApiResult<StatusCode> {
    a.require_kind(&[SessionKind::Mp, SessionKind::Unlock, SessionKind::Web])?;
    let ctx = a.0;
    let rid: [u8; 16] = op
        .target()
        .as_bytes()
        .try_into()
        .map_err(|_| ApiError::bad_request())?;
    let account_id = ctx.account_id;

    // Settle first (its expiry/supersession commits even if the cancel is then refused).
    let now = state.now();
    let found = state
        .db
        .write(move |c| {
            let acct = accounts::get(c, &account_id)?.ok_or_else(ApiError::internal)?;
            match store::get(c, &account_id, &rid)? {
                None => Ok(false),
                Some(row) => {
                    lifecycle::settle(c, row, acct.recovery_gen, now)?;
                    Ok(true)
                }
            }
        })
        .await?;
    if !found {
        return Err(ApiError::not_found());
    }

    let msg = op.msg;
    let now = state.now();
    state
        .db
        .write(move |c| {
            // A recovery started on a keyless account can't be cancelled (D83: the kit wins).
            let cancellable: i64 = c.query_row(
                "SELECT cancellable FROM recoveries WHERE recovery_id = ?1",
                [&rid[..]],
                |r| r.get(0),
            )?;
            if cancellable == 0 {
                return Err(ApiError::recovery_not_cancellable());
            }
            // Rolled back with the rest if the recovery has already ended: the step-up is only
            // spent by a cancel that happens.
            check_and_consume(c, &ctx.session_id, &msg, false, false, now)?;
            let row = store::get(c, &account_id, &rid)?.ok_or_else(ApiError::not_found)?;
            if !row.state.is_open() {
                return Err(ended_error(&row));
            }
            let name = devices::get(c, &ctx.device_id)?
                .map_or_else(|| "an enrolled device".to_owned(), |d| d.name);
            lifecycle::end_with_effects(
                c,
                &row,
                EndKind::Cancelled,
                Some((&ctx.device_id, &name)),
                Some(
                    AuditEntry::new("recovery_cancelled", Outcome::Ok)
                        .device(ctx.device_id)
                        .session(ctx.session_id)
                        .node(&ctx.node),
                ),
                now,
            )?;
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
