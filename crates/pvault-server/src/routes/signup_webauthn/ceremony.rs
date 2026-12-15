//! The ceremony object (api.md §2, §4.4, §4.5, §4.9, §4.11; data-model `ceremonies`): creation for
//! every kind, `GET /v1/ceremonies/{id}` (row 4) and `POST /v1/ceremonies/{id}` (row 5).
//!
//! A ceremony id is single-use, 128-bit, TTL 5 min and **not a bearer credential** (api.md §4.5):
//! satisfying it only marks the row; the result is consumed by whoever the row is bound to (the device
//! whose `DeviceSignKP` signs `enrol/finish`, the session that started a step-up or key add, the web
//! device's `auth/login`, `signup/finish` of the same sign-up).
//!
//! Kinds and who creates them:
//!
//! | Kind | WebAuthn | Created by | Satisfied → |
//! |---|---|---|---|
//! | `signup_register` | create | `signup/begin`, then each satisfied one creates the next | `attestation_result`, committed at `signup/finish` |
//! | `key_add` | create | `security-keys/begin` | `attestation_result`, committed at `security-keys/finish` |
//! | `enrol` | get | `enrol/begin` | consumed by `enrol/finish` |
//! | `stepup` | get | [`begin_stepup`] (auth's `stepup/begin`, row 15) | the session's step-up record (`auth::stepup::record`) |
//! | `login` | get | [`begin_web_login`] (auth's `auth/challenge` for a `web` device, D43) | consumed by `auth/login` |
//!
//! Every assertion runs the sign-counter compare-and-set on the stored key (research/webauthn-spike.md
//! §7); a counter that didn't go up is `possible_clone`: rejected, audited, Pushover, never deleted.

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use pvault_core::device::{SessionId, SignAlg, StepUpPurpose};
use pvault_core::encoding::{AccountId, DeviceId, decode_b64url_array, encode_b64url};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use webauthn_rs::prelude::{AttestedPasskey, PublicKeyCredential, RegisterPublicKeyCredential};

use super::store::{self, CredentialRow};
use super::wire::{credential_fingerprint_text, fingerprint_text};
use crate::auth::session::SessionCtx;
use crate::auth::stepup::{self, BeginTarget};
use crate::db::audit::{self, AuditEntry, Outcome};
use crate::db::ceremonies::{self, CEREMONY_TTL_MS, CeremonyKind, CeremonyRow};
use crate::db::devices::{self, DeviceRow};
use crate::error::{ApiError, ApiResult};
use crate::gate::NodeIdentity;
use crate::http::encoding::{ApiJson, ApiPath, json_response};
use crate::http::ratelimit::{self, FailureKind, ThrottleKind, keys};
use crate::http::role::Platform;
use crate::rng::{ServerRng, random_array};
use crate::routes::misc::push::{Alert, clean_name, enqueue_alert_note};
use crate::state::AppState;
use crate::webauthn::{
    Assertion, NewCredential, Reason, RelyingParty, read_passkey, write_passkey,
};

/// WebAuthn failures (account-wide, 24 h) that trigger a Pushover alert (api.md §1.8), then again at
/// 50, 100, 200, … ([`ratelimit::alert_due`]).
pub const ALERT_WEBAUTHN_FAILURES: i64 = 10;
const DAY_MS: i64 = 24 * 3600 * 1000;

/// The device a ceremony is bound to.
#[derive(Debug, Clone)]
pub struct CeremonyDevice {
    /// Id.
    pub device_id: DeviceId,
    /// Name (shown on the ceremony page).
    pub name: String,
    /// Platform: decides the origin the response must carry (D38).
    pub platform: Platform,
    /// `sign_alg`.
    pub sign_alg: SignAlg,
    /// `DeviceSignKP` public key (its fingerprint is shown on the ceremony page).
    pub sign_pk: Vec<u8>,
}

impl From<&DeviceRow> for CeremonyDevice {
    fn from(d: &DeviceRow) -> Self {
        Self {
            device_id: d.device_id,
            name: d.name.clone(),
            platform: d.platform,
            sign_alg: d.sign_alg,
            sign_pk: d.sign_pk.clone(),
        }
    }
}

/// What a new ceremony is bound to (data-model `ceremonies` columns).
#[derive(Debug, Clone)]
pub struct Begin<'a> {
    /// Kind.
    pub kind: CeremonyKind,
    /// Account (`None` only for `signup_register`).
    pub account_id: Option<AccountId>,
    /// Step-up purpose.
    pub purpose: Option<StepUpPurpose>,
    /// Sign-up window (= `signup_id`).
    pub window_id: Option<[u8; 16]>,
    /// Created after a valid `AuthKey`, session or setup token: failures count toward the rate
    /// limit (CR-18).
    pub authenticated: bool,
    /// Bound device.
    pub device: &'a CeremonyDevice,
    /// Step-up / key add: the session that may consume it.
    pub session_id: Option<SessionId>,
    /// `key_remove`: the key that may not satisfy it.
    pub exclude_credential: Option<Vec<u8>>,
    /// Step-up target.
    pub stepup_target: Option<Vec<u8>>,
    /// Web login: the `login` challenge it belongs to.
    pub bound_challenge: Option<[u8; 32]>,
    /// The creating node.
    pub node: &'a NodeIdentity,
}

/// A created ceremony: the `ceremony` object of api.md §2.
#[derive(Debug, Clone)]
pub struct IssuedCeremony {
    /// Id.
    pub ceremony_id: [u8; 16],
    /// Kind.
    pub kind: CeremonyKind,
    /// Step-up purpose.
    pub purpose: Option<StepUpPurpose>,
    /// `PublicKeyCredentialCreationOptions` / `…RequestOptions` JSON (WebAuthn L3 `toJSON` form, for
    /// `PublicKeyCredential.parse{Creation,Request}OptionsFromJSON`).
    pub options: Value,
    /// Expiry, ms.
    pub expires_at: i64,
    /// `https://vault.example.com/ceremony#id=<id>` (api.md §4.5 handoff).
    pub handoff_url: String,
    /// Step-up: the nonce its challenge was derived from (crypto §8.2), returned as
    /// `stepup_nonce` so the client can recompute the challenge before it asserts (IP-9 weakness 1,
    /// D97).
    pub stepup_nonce: Option<[u8; 32]>,
}

impl IssuedCeremony {
    /// `{ceremony_id, kind, options, expires_at, handoff_url}` (+ `purpose` for a step-up).
    pub fn to_json(&self) -> Value {
        let mut v = json!({
            "ceremony_id": encode_b64url(&self.ceremony_id),
            "kind": self.kind.as_str(),
            "options": self.options,
            "expires_at": self.expires_at,
            "handoff_url": self.handoff_url,
        });
        if let Some(p) = self.purpose {
            v["purpose"] = json!(p.name());
        }
        if let Some(n) = &self.stepup_nonce {
            v["stepup_nonce"] = json!(encode_b64url(n));
        }
        v
    }
}

#[allow(clippy::too_many_arguments)]
fn insert(
    conn: &Connection,
    rp: &RelyingParty,
    rng: &dyn ServerRng,
    now: i64,
    b: &Begin<'_>,
    options: Value,
    state: Vec<u8>,
) -> ApiResult<IssuedCeremony> {
    let ceremony_id = random_array::<16>(rng)?;
    let expires_at = now + CEREMONY_TTL_MS;
    ceremonies::insert(
        conn,
        &CeremonyRow {
            ceremony_id,
            account_id: b.account_id,
            kind: b.kind,
            purpose: b.purpose.map(|p| p.name().to_owned()),
            window_id: b.window_id,
            authenticated: b.authenticated,
            device_id: Some(b.device.device_id),
            device_name: Some(b.device.name.clone()),
            platform: Some(b.device.platform.as_str().to_owned()),
            sign_alg: Some(b.device.sign_alg.code()),
            sign_pk: Some(b.device.sign_pk.clone()),
            session_id: b.session_id,
            exclude_credential: b.exclude_credential.clone(),
            stepup_target: b.stepup_target.clone(),
            bound_challenge: b.bound_challenge,
            webauthn_state: state,
            satisfied_at: None,
            satisfied_credential: None,
            satisfied_origin: None,
            attestation_result: None,
            created_at: now,
            expires_at,
            consumed_at: None,
            created_node: b.node.node_stable_id.clone(),
        },
    )?;
    store::set_options(conn, &ceremony_id, &options.to_string())?;
    Ok(IssuedCeremony {
        ceremony_id,
        kind: b.kind,
        purpose: b.purpose,
        options,
        expires_at,
        handoff_url: format!(
            "{}/ceremony#id={}",
            rp.origins().web.trim_end_matches('/'),
            encode_b64url(&ceremony_id)
        ),
        stepup_nonce: None,
    })
}

/// Creates a registration ceremony (`signup_register`, `key_add`) for user `user_id` (=
/// `account_id`) with `exclude` as `excludeCredentials` (api.md §2 rule 1: the account's stored keys
/// plus every key registered earlier in the same window).
#[allow(clippy::too_many_arguments)]
pub fn create_registration(
    conn: &Connection,
    rp: &RelyingParty,
    rng: &dyn ServerRng,
    now: i64,
    b: &Begin<'_>,
    user_id: [u8; 16],
    username: &str,
    exclude: &[Vec<u8>],
) -> ApiResult<IssuedCeremony> {
    let (options, state) = rp.start_registration(user_id, username, exclude)?;
    insert(conn, rp, rng, now, b, options, state)
}

/// Creates an assertion ceremony (`enrol`, `login`, `stepup`) allowing exactly `allowed`. No key left
/// to allow → `403 webauthn_required`.
pub fn create_assertion(
    conn: &Connection,
    rp: &RelyingParty,
    rng: &dyn ServerRng,
    now: i64,
    b: &Begin<'_>,
    allowed: &[CredentialRow],
) -> ApiResult<IssuedCeremony> {
    create_assertion_with(conn, rp, rng, now, b, allowed, None)
}

fn create_assertion_with(
    conn: &Connection,
    rp: &RelyingParty,
    rng: &dyn ServerRng,
    now: i64,
    b: &Begin<'_>,
    allowed: &[CredentialRow],
    challenge: Option<&[u8; 32]>,
) -> ApiResult<IssuedCeremony> {
    let creds = allowed
        .iter()
        .map(|c| read_passkey(&c.credential))
        .collect::<ApiResult<Vec<AttestedPasskey>>>()?;
    let (options, state) = rp.start_assertion_with(&creds, challenge)?;
    insert(conn, rp, rng, now, b, options, state)
}

/// The step-up ceremony (api.md §4.9) for `stepup/begin` (row 15, auth module): an assertion over the
/// account's keys minus `exclude_credential_id`, bound to the session and its device, carrying the
/// validated purpose and target ([`crate::auth::stepup::validate_begin`]). When it is satisfied the
/// session's step-up record is set ([`crate::auth::stepup::record`]). The caller does the role and
/// purpose checks of §4.16 first.
pub fn begin_stepup(
    conn: &Connection,
    rp: &RelyingParty,
    rng: &dyn ServerRng,
    now: i64,
    ctx: &SessionCtx,
    begin: &BeginTarget,
) -> ApiResult<IssuedCeremony> {
    let device = device_of_session(conn, ctx)?;
    let all = store::list_credentials(conn, &ctx.account_id)?;
    // D101 (api.md §4.9): the downgrade. A `key_remove` step-up whose target is the account's last
    // active key lists exactly that key and excludes nothing (crypto §26.6: the last key removes
    // itself); `key_delete` then takes it only as the downgrade, with its own checks.
    let downgrade = begin.purpose == StepUpPurpose::KeyRemove
        && matches!(all.as_slice(), [only] if Some(&only.credential_id) == begin.target.as_ref());
    let exclude = if downgrade {
        None
    } else {
        begin.exclude_credential_id.clone()
    };
    let allowed: Vec<CredentialRow> = all
        .into_iter()
        .filter(|c| Some(&c.credential_id) != exclude.as_ref())
        .collect();
    // crypto §8.2 (orchestrator decision 2026-11-25): the challenge is derived from a fresh nonce,
    // the purpose, the target, the account and the device, so another device can check later which
    // operation the touch was for (api.md §19.4).
    let nonce = random_array::<32>(rng)?;
    let challenge = crate::webauthn::stepup_challenge(
        &nonce,
        begin.purpose,
        begin.target.as_deref().unwrap_or(&[]),
        &ctx.account_id,
        &device.device_id,
    );
    let mut issued = create_assertion_with(
        conn,
        rp,
        rng,
        now,
        &Begin {
            kind: CeremonyKind::Stepup,
            account_id: Some(ctx.account_id),
            purpose: Some(begin.purpose),
            window_id: None,
            authenticated: true,
            device: &device,
            session_id: Some(ctx.session_id),
            exclude_credential: exclude,
            stepup_target: begin.target.clone(),
            bound_challenge: None,
            node: &ctx.node,
        },
        &allowed,
        Some(&challenge),
    )?;
    conn.execute(
        "UPDATE ceremonies SET stepup_nonce = ?2 WHERE ceremony_id = ?1",
        rusqlite::params![&issued.ceremony_id[..], &nonce[..]],
    )?;
    issued.stepup_nonce = Some(nonce);
    Ok(issued)
}

/// The web viewer's `login` ceremony (D5a, D43; api.md §4.2, §4.3) for `auth/challenge` (row 7, auth
/// module): an assertion over the account's keys, bound to the `web` device and the `login`
/// challenge just issued. Not "authenticated" in the CR-18 sense (no `AuthKey` yet), so its failures
/// don't count toward the per-`(account, node)` block. `auth/login` consumes it with
/// [`take_satisfied`] and checks `device_id` and `bound_challenge`.
pub fn begin_web_login(
    conn: &Connection,
    rp: &RelyingParty,
    rng: &dyn ServerRng,
    now: i64,
    device: &DeviceRow,
    challenge: &[u8; 32],
    node: &NodeIdentity,
) -> ApiResult<IssuedCeremony> {
    let d = CeremonyDevice::from(device);
    let allowed = store::list_credentials(conn, &device.account_id)?;
    create_assertion(
        conn,
        rp,
        rng,
        now,
        &Begin {
            kind: CeremonyKind::Login,
            account_id: Some(device.account_id),
            purpose: None,
            window_id: None,
            authenticated: false,
            device: &d,
            session_id: None,
            exclude_credential: None,
            stepup_target: None,
            bound_challenge: Some(*challenge),
            node,
        },
        &allowed,
    )
}

/// Assertion options and state for a `login` or `stepup` ceremony row that another module inserted
/// itself (api.md §4.3, §4.9): `allowCredentials` = the account's keys minus `exclude_credential`
/// (`key_remove`). Returns the `PublicKeyCredentialRequestOptions` JSON and the serialised state for
/// `ceremonies.webauthn_state`; the caller stores the options with
/// [`store::set_options`] after inserting the row (or uses [`begin_stepup`] / [`begin_web_login`],
/// which do both). No key left → `403 webauthn_required`.
pub fn start_assertion(
    conn: &Connection,
    rp: &RelyingParty,
    account_id: &AccountId,
    exclude_credential: Option<&[u8]>,
) -> ApiResult<(Value, Vec<u8>)> {
    let creds = store::list_credentials(conn, account_id)?
        .into_iter()
        .filter(|c| Some(c.credential_id.as_slice()) != exclude_credential)
        .map(|c| read_passkey(&c.credential))
        .collect::<ApiResult<Vec<AttestedPasskey>>>()?;
    rp.start_assertion(&creds)
}

/// For a `login` / `stepup` row with an empty `webauthn_state`: start the assertion and store state
/// and options, if nobody did yet. Returns the options when it started one.
fn start_lazily(c: &Connection, rp: &RelyingParty, row: &CeremonyRow) -> ApiResult<Option<Value>> {
    let (CeremonyKind::Login | CeremonyKind::Stepup, Some(account)) = (row.kind, row.account_id)
    else {
        return Ok(None);
    };
    let (options, state) = start_assertion(c, rp, &account, row.exclude_credential.as_deref())?;
    if store::init_state(c, &row.ceremony_id, &state, &options.to_string())? {
        Ok(Some(options))
    } else {
        Ok(None)
    }
}

/// Consumes a satisfied ceremony of `kind` (single use), for the endpoint that finishes it. Unknown or
/// another kind → `404 not_found`; past its TTL → `410 ceremony_expired`; not satisfied → `403
/// webauthn_required`; already consumed → `409 already_processed` (a retry of a session-creating
/// request, api.md §1.6). The caller checks the binding (device, session, account, challenge).
pub fn take_satisfied(
    conn: &Connection,
    ceremony_id: &[u8; 16],
    kind: CeremonyKind,
    now: i64,
) -> ApiResult<CeremonyRow> {
    let row = ceremonies::get(conn, ceremony_id)?
        .filter(|r| r.kind == kind)
        .ok_or_else(ApiError::not_found)?;
    if row.consumed_at.is_some() {
        return Err(ApiError::already_processed());
    }
    if now >= row.expires_at {
        return Err(ApiError::ceremony_expired());
    }
    if row.satisfied_at.is_none() || row.satisfied_credential.is_none() {
        return Err(ApiError::webauthn_required());
    }
    if !ceremonies::consume(conn, ceremony_id, now)? {
        return Err(ApiError::already_processed());
    }
    Ok(row)
}

/// A registration verified by a ceremony POST and kept in `ceremonies.attestation_result` until the
/// finishing endpoint commits it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingKey {
    /// The credential (`webauthn-rs` `AttestedPasskey`).
    pub passkey: AttestedPasskey,
    /// AAGUID bytes.
    pub aaguid: [u8; 16],
    /// Model name.
    pub model: String,
    /// `clientDataJSON.origin`.
    pub origin: String,
    /// The MDS certification level, when registered with metadata (api.md §20.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_level: Option<String>,
    /// The BLOB `no` it was checked against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mds_no: Option<u64>,
    /// The registration response as sent, `{client_data_json, attestation_object}` (base64url),
    /// kept for the `key_add` evidence of a bound key add (D88, crypto §8.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration: Option<Value>,
}

impl PendingKey {
    /// Reads `attestation_result`.
    pub fn read(bytes: &[u8]) -> ApiResult<Self> {
        serde_json::from_slice(bytes).map_err(|_| {
            tracing::error!("stored attestation result does not parse");
            ApiError::internal()
        })
    }

    /// The credential id.
    pub fn credential_id(&self) -> &[u8] {
        self.passkey.cred_id()
    }

    /// What a client shows so the user can tell that **their** key answered the registration (review
    /// 2026-11-13, finding 5; api.md §4.5): `{credential_id, credential_fingerprint, aaguid, model}`.
    pub fn registered_json(&self) -> Value {
        registered_json(self.credential_id(), &self.aaguid, &self.model)
    }
}

/// `{credential_id, credential_fingerprint, aaguid, model}` of a registered or registering key.
pub fn registered_json(credential_id: &[u8], aaguid: &[u8; 16], model: &str) -> Value {
    json!({
        "credential_id": encode_b64url(credential_id),
        "credential_fingerprint": credential_fingerprint_text(credential_id),
        "aaguid": webauthn_rs::prelude::Uuid::from_bytes(*aaguid).hyphenated().to_string(),
        "model": model,
    })
}

/// Parses a 16-byte base64url ceremony id from the path (`400` if malformed).
pub fn parse_ceremony_id(s: &str) -> ApiResult<[u8; 16]> {
    decode_b64url_array::<16>(s).map_err(|_| ApiError::bad_request())
}

// --- GET /v1/ceremonies/{id} ------------------------------------------------------------------------

/// Row 4: what the ceremony page (or an app) needs to run the WebAuthn step: `kind`, `purpose`,
/// `device_name`, `platform`, `fingerprint`, `options`, `expires_at`, `satisfied`. Gate only; the id
/// is the only key. Throttled per node (30 / min). Unknown → 404; consumed or expired → 410.
///
/// A satisfied `key_add` registration also carries `registration` (`{client_data_json,
/// attestation_object}` as the key answered, base64url) **only** for the session that started the
/// ceremony (D92 Q-B): that client checks the bound key add's chain of trust from it (crypto §8.2)
/// when the registration ran elsewhere (the Android handoff page). Everyone else gets `null`.
pub async fn get_ceremony(
    State(state): State<AppState>,
    node: NodeIdentity,
    session: Result<crate::auth::session::Authed, crate::auth::session::SessionRejection>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<ApiJson<Value>> {
    let now = state.now();
    state
        .throttle
        .check(ThrottleKind::Ceremony, &node.node_stable_id, now)?;
    let id = parse_ceremony_id(&id)?;
    let rp = RelyingParty::from_config(&state.config)?;
    let (row, options) = state
        .db
        .write(move |c| {
            let row = ceremonies::get(c, &id)?.ok_or_else(ApiError::not_found)?;
            if row.webauthn_state.is_empty()
                && row.satisfied_at.is_none()
                && row.consumed_at.is_none()
                && now < row.expires_at
            {
                // Defensive: a `login` / `stepup` row inserted without WebAuthn state (every
                // creator now goes through `begin_stepup` / `begin_web_login`): start it now, once.
                if let Some(o) = start_lazily(c, &rp, &row)? {
                    let row = ceremonies::get(c, &id)?.ok_or_else(ApiError::not_found)?;
                    return Ok((row, Some(o.to_string())));
                }
            }
            let options = store::get_options(c, &id)?;
            Ok((row, options))
        })
        .await?;
    if row.consumed_at.is_some() || now >= row.expires_at {
        return Err(ApiError::ceremony_expired());
    }
    let options: Value = options
        .as_deref()
        .and_then(|o| serde_json::from_str(o).ok())
        .unwrap_or(Value::Null);
    // A satisfied registration names the key that answered it, so the app can compare it with the key
    // the user holds before finishing (api.md §4.5, review 2026-11-13 finding 5).
    let pending = match (row.kind, row.attestation_result.as_deref()) {
        (CeremonyKind::SignupRegister | CeremonyKind::KeyAdd, Some(bytes)) => {
            Some(PendingKey::read(bytes)?)
        }
        _ => None,
    };
    let registered = pending
        .as_ref()
        .map_or(Value::Null, PendingKey::registered_json);
    let starter = session
        .as_ref()
        .is_ok_and(|a| row.session_id.is_some_and(|s| s == a.session_id));
    let registration = match &pending {
        Some(p) if starter && row.kind == CeremonyKind::KeyAdd => {
            p.registration.clone().unwrap_or(Value::Null)
        }
        _ => Value::Null,
    };
    Ok(ApiJson(json!({
        "ceremony_id": encode_b64url(&row.ceremony_id),
        "kind": row.kind.as_str(),
        "purpose": row.purpose,
        "device_name": row.device_name,
        "platform": row.platform,
        "fingerprint": row.sign_pk.as_deref().map(fingerprint_text),
        "options": options,
        "expires_at": row.expires_at,
        "satisfied": row.satisfied_at.is_some(),
        "registered": registered,
        "registration": registration,
    })))
}

// --- POST /v1/ceremonies/{id} -----------------------------------------------------------------------

/// Row 5 body: the `PublicKeyCredential` as `toJSON()` serialises it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CeremonyPost {
    /// The credential.
    pub credential: Value,
}

/// What the POST needs besides the row.
struct Loaded {
    row: CeremonyRow,
    /// The account the rate limit and alerts are keyed on (the sign-up's account for
    /// `signup_register`).
    account: Option<AccountId>,
    platform: Platform,
}

fn load(conn: &Connection, id: &[u8; 16], now: i64) -> ApiResult<Loaded> {
    let row = ceremonies::get(conn, id)?.ok_or_else(ApiError::not_found)?;
    if row.consumed_at.is_some() || now >= row.expires_at || row.satisfied_at.is_some() {
        return Err(ApiError::ceremony_expired());
    }
    if row.webauthn_state.is_empty() {
        // Never started (no options were ever sent), so no response can match it.
        return Err(Reason::InvalidResponse.to_error());
    }
    let account = match (row.account_id, row.window_id) {
        (Some(a), _) => Some(a),
        (None, Some(w)) => store::get_signup(conn, &w)?.map(|s| s.account_id),
        (None, None) => None,
    };
    let platform = row
        .platform
        .as_deref()
        .and_then(Platform::parse)
        .ok_or_else(|| {
            tracing::error!("ceremony without a platform");
            ApiError::internal()
        })?;
    Ok(Loaded {
        row,
        account,
        platform,
    })
}

/// Row 5: verifies the WebAuthn response for the ceremony and marks it satisfied.
///
/// Order: per-node throttle (30 / min) → ceremony exists (404), not consumed/expired/satisfied (410)
/// → for an authenticated ceremony, the `(account, node)` WebAuthn block (429) → the crate's
/// verification and our origin ↔ platform check → in one transaction: credential-id uniqueness
/// (registrations) or the sign-count compare-and-set (assertions), `satisfied_*`, and per kind the
/// next sign-up ceremony or the step-up record. Any failure → `422 webauthn_failed` with
/// `details.reason`, audited, counted (authenticated ceremonies only, CR-18; Pushover at 10 / 24 h);
/// `possible_clone` also pushes at high priority. The ceremony stays open for another try.
///
/// Response: `{satisfied: true}`; for `signup_register` also `registered_count` and `next` (the next
/// registration ceremony of the same sign-up, or `null` once the sign-up expired).
pub async fn post_ceremony(
    State(state): State<AppState>,
    node: NodeIdentity,
    ApiPath(id): ApiPath<String>,
    ApiJson(body): ApiJson<CeremonyPost>,
) -> ApiResult<Response> {
    let now = state.now();
    state
        .throttle
        .check(ThrottleKind::Ceremony, &node.node_stable_id, now)?;
    let id = parse_ceremony_id(&id)?;
    let rp = RelyingParty::from_config(&state.config)?;
    let loaded = state.db.read(move |c| load(c, &id, now)).await?;
    if loaded.row.authenticated
        && let Some(a) = loaded.account
    {
        let k = keys::webauthn(&a, &node.node_stable_id);
        state
            .db
            .read(move |c| ratelimit::check_blocked(c, &k, now))
            .await?;
    }

    let verified = verify(&rp, &loaded, body.credential)?;
    let outcome = match verified {
        Ok(v) => {
            let (rp2, node2, state2) = (rp.clone(), node.clone(), state.clone());
            let row = loaded.row.clone();
            let platform = loaded.platform;
            state
                .db
                .write(move |c| commit(c, &rp2, &state2, &node2, now, &row, platform, v))
                .await?
        }
        Err(f) => Err(f),
    };
    match outcome {
        Ok(v) => Ok(json_response(http::StatusCode::OK, &v)),
        Err(f) => {
            record_failure(&state, &loaded, &node, f.clone(), now).await?;
            Ok(f.reason.to_error().into_response())
        }
    }
}

/// A rejected response: the reason and the credential id the client claimed (for the clone alert).
#[derive(Debug, Clone)]
struct Failure {
    reason: Reason,
    credential_id: Option<Vec<u8>>,
}

impl From<Reason> for Failure {
    fn from(reason: Reason) -> Self {
        Self {
            reason,
            credential_id: None,
        }
    }
}

enum Verified {
    Registration(Box<NewCredential>, Value),
    Assertion(Assertion),
}

fn verify(
    rp: &RelyingParty,
    l: &Loaded,
    credential: Value,
) -> ApiResult<Result<Verified, Failure>> {
    match l.row.kind {
        CeremonyKind::SignupRegister | CeremonyKind::KeyAdd => {
            let Ok(reg) = serde_json::from_value::<RegisterPublicKeyCredential>(credential) else {
                return Ok(Err(Reason::InvalidResponse.into()));
            };
            let raw = json!({
                "client_data_json": encode_b64url(reg.response.client_data_json.as_ref()),
                "attestation_object": encode_b64url(reg.response.attestation_object.as_ref()),
            });
            Ok(rp
                .finish_registration(&reg, &l.row.webauthn_state, l.platform)?
                .map(|k| Verified::Registration(Box::new(k), raw))
                .map_err(|r| Failure {
                    reason: r,
                    credential_id: Some(reg.raw_id.clone()),
                }))
        }
        CeremonyKind::Enrol | CeremonyKind::Login | CeremonyKind::Stepup => {
            let Ok(pkc) = serde_json::from_value::<PublicKeyCredential>(credential) else {
                return Ok(Err(Reason::InvalidResponse.into()));
            };
            Ok(rp
                .finish_assertion(&pkc, &l.row.webauthn_state, l.platform)?
                .map(Verified::Assertion)
                .map_err(|r| Failure {
                    reason: r,
                    credential_id: Some(pkc.raw_id.clone()),
                }))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn commit(
    c: &Connection,
    rp: &RelyingParty,
    state: &AppState,
    node: &NodeIdentity,
    now: i64,
    row: &CeremonyRow,
    platform: Platform,
    v: Verified,
) -> ApiResult<Result<Value, Failure>> {
    match v {
        Verified::Registration(k, raw) => {
            commit_registration(c, rp, state, node, now, row, platform, *k, raw)
        }
        Verified::Assertion(a) => commit_assertion(c, node, now, row, a),
    }
}

#[allow(clippy::too_many_arguments)]
fn commit_registration(
    c: &Connection,
    rp: &RelyingParty,
    state: &AppState,
    node: &NodeIdentity,
    now: i64,
    row: &CeremonyRow,
    platform: Platform,
    k: NewCredential,
    raw: Value,
) -> ApiResult<Result<Value, Failure>> {
    let excluded = Failure {
        reason: Reason::ExcludedCredential,
        credential_id: Some(k.credential_id.clone()),
    };
    // api.md §2 rule 1: unique across every account, and not registered earlier in this window.
    if store::credential_exists(c, &k.credential_id)? {
        return Ok(Err(excluded));
    }
    let earlier: Vec<Vec<u8>> = match (row.kind, row.window_id, row.account_id) {
        (CeremonyKind::SignupRegister, Some(w), _) => ceremonies::list_window(c, &w)?
            .into_iter()
            .filter_map(|r| r.satisfied_credential)
            .collect(),
        (CeremonyKind::KeyAdd, _, Some(a)) => store::pending_key_add_credentials(c, &a, now)?,
        _ => Vec::new(),
    };
    if earlier.contains(&k.credential_id) {
        return Ok(Err(excluded));
    }
    let pending = PendingKey {
        aaguid: k.aaguid,
        model: k.model.clone(),
        origin: k.origin.clone(),
        passkey: k.passkey,
        cert_level: k.cert_level.map(|l| l.as_str().to_owned()),
        mds_no: k.mds_no,
        registration: (row.kind == CeremonyKind::KeyAdd).then_some(raw),
    };
    let registered = pending.registered_json();
    let bytes = serde_json::to_vec(&pending).map_err(|_| ApiError::internal())?;
    if !ceremonies::mark_satisfied(
        c,
        &row.ceremony_id,
        now,
        &k.credential_id,
        &k.origin,
        Some(&bytes),
        None,
    )? {
        return Err(ApiError::ceremony_expired());
    }
    if row.kind != CeremonyKind::SignupRegister {
        return Ok(Ok(json!({ "satisfied": true, "registered": registered })));
    }
    // Sign-up: count this window's keys and open the next registration (api.md §3 loop).
    let Some(window) = row.window_id else {
        return Err(ApiError::internal());
    };
    let window_keys: Vec<Vec<u8>> = ceremonies::list_window(c, &window)?
        .into_iter()
        .filter_map(|r| r.satisfied_credential)
        .collect();
    let signup = store::get_signup(c, &window)?.ok_or_else(ApiError::internal)?;
    let next = if signup.consumed_at.is_none() && now < signup.expires_at {
        let device = CeremonyDevice {
            device_id: signup.device_id,
            name: signup.device_name.clone(),
            platform,
            sign_alg: SignAlg::from_code(signup.sign_alg).map_err(|_| ApiError::internal())?,
            sign_pk: signup.sign_pk.clone(),
        };
        let next = create_registration(
            c,
            rp,
            state.rng.as_ref(),
            now,
            &Begin {
                kind: CeremonyKind::SignupRegister,
                account_id: None,
                purpose: None,
                window_id: Some(window),
                authenticated: true,
                device: &device,
                session_id: None,
                exclude_credential: None,
                stepup_target: None,
                bound_challenge: None,
                node,
            },
            *signup.account_id.as_bytes(),
            &signup.username,
            &window_keys,
        )?;
        next.to_json()
    } else {
        Value::Null
    };
    Ok(Ok(json!({
        "satisfied": true,
        "registered": registered,
        "registered_count": window_keys.len(),
        "next": next,
    })))
}

fn commit_assertion(
    c: &Connection,
    node: &NodeIdentity,
    now: i64,
    row: &CeremonyRow,
    a: Assertion,
) -> ApiResult<Result<Value, Failure>> {
    let fail = |reason| {
        Ok(Err(Failure {
            reason,
            credential_id: Some(a.credential_id.clone()),
        }))
    };
    let Some(account) = row.account_id else {
        return Err(ApiError::internal());
    };
    // A `key_remove` step-up must come from another key (TM-R17); allowCredentials already left it
    // out, this is the server-side check.
    if row.exclude_credential.as_deref() == Some(a.credential_id.as_slice()) {
        return fail(Reason::UnknownCredential);
    }
    let Some(stored) = store::get_credential(c, &account, &a.credential_id)? else {
        return fail(Reason::UnknownCredential);
    };
    // api.md §20.3 (D83 Q5): with `mds_block_compromised_existing`, a key whose model got a
    // compromise report is refused, except for `key_add` / `key_remove` step-ups (so the account can
    // still add a replacement and remove the flagged keys).
    if crate::policy::runtime::mds_block_compromised_existing()
        && store::credential_mds_flag(c, &a.credential_id)?.is_some()
    {
        let replacing = row.kind == CeremonyKind::Stepup
            && matches!(row.purpose.as_deref(), Some("key_add" | "key_remove"));
        if !replacing {
            return fail(Reason::NotAllowedAuthenticator);
        }
    }
    let mut passkey = read_passkey(&stored.credential)?;
    passkey.update_credential(&a.result);
    let blob = write_passkey(&passkey)?;
    // research/webauthn-spike.md §7: our own compare-and-set, because the crate compared against the
    // copy taken at begin.
    if !store::cas_sign_count(c, &account, &a.credential_id, &blob, a.counter, now)? {
        return fail(Reason::PossibleClone);
    }
    if !ceremonies::mark_satisfied(
        c,
        &row.ceremony_id,
        now,
        &a.credential_id,
        &a.origin,
        None,
        None,
    )? {
        return Err(ApiError::ceremony_expired());
    }
    if row.kind == CeremonyKind::Stepup {
        let (Some(session), Some(purpose)) = (
            row.session_id,
            row.purpose.as_deref().and_then(StepUpPurpose::from_name),
        ) else {
            return Err(ApiError::internal());
        };
        stepup::record(
            c,
            &session,
            purpose,
            row.stepup_target.as_deref(),
            &a.credential_id,
            now,
        )?;
        let nonce: Option<Vec<u8>> = c.query_row(
            "SELECT stepup_nonce FROM ceremonies WHERE ceremony_id = ?1",
            [&row.ceremony_id[..]],
            |r| r.get(0),
        )?;
        let nonce = nonce.and_then(|n| <[u8; 32]>::try_from(n.as_slice()).ok());
        crate::db::sessions::set_stepup_evidence(c, &session, nonce.as_ref(), &a.raw.to_string())?;
        let mut e = AuditEntry::new("stepup", Outcome::Ok)
            .account(account)
            .session(session)
            .node(node)
            .origin(&a.origin)
            .credential(&a.credential_id)
            .detail(json!({ "purpose": purpose.name() }));
        if let Some(d) = row.device_id {
            e = e.device(d);
        }
        audit::record(c, now, &e)?;
    }
    Ok(Ok(json!({ "satisfied": true })))
}

async fn record_failure(
    state: &AppState,
    l: &Loaded,
    node: &NodeIdentity,
    f: Failure,
    now: i64,
) -> ApiResult<()> {
    let row = l.row.clone();
    let account = l.account;
    let node = node.clone();
    state
        .db
        .write_always(move |c| {
            if row.authenticated
                && let Some(a) = account
            {
                ratelimit::record_failure(
                    c,
                    FailureKind::WebAuthn,
                    &keys::webauthn(&a, &node.node_stable_id),
                    now,
                )?;
                let n = ratelimit::bump_alert(c, &keys::alert_webauthn(&a), DAY_MS, now)?;
                if ratelimit::alert_due(n, ALERT_WEBAUTHN_FAILURES) {
                    enqueue_alert_note(
                        c,
                        now,
                        Alert::WebAuthnFailures,
                        row.device_name.as_deref(),
                        Some(&node.node_name),
                        Some(&format!("Count: {n} in 24 hours.")),
                    )?;
                }
            }
            let mut e = AuditEntry::new("webauthn_failed", Outcome::Fail)
                .node(&node)
                .detail(json!({ "reason": f.reason.as_str(), "kind": row.kind.as_str() }));
            if let Some(a) = account {
                e = e.account(a);
            }
            if let Some(d) = row.device_id {
                e = e.device(d);
            }
            if let Some(s) = row.session_id {
                e = e.session(s);
            }
            if let Some(cid) = f.credential_id.as_deref().filter(|c| c.len() <= 1023) {
                e = e.credential(cid);
            }
            audit::record(c, now, &e)?;
            if f.reason == Reason::PossibleClone {
                let nickname = match (account, f.credential_id.as_deref()) {
                    (Some(a), Some(cid)) => store::get_credential(c, &a, cid)?.map(|k| k.nickname),
                    _ => None,
                };
                enqueue_alert_note(
                    c,
                    now,
                    Alert::PossibleClone,
                    row.device_name.as_deref(),
                    Some(&node.node_name),
                    Some(&format!(
                        "Key: {}.",
                        clean_name(nickname.as_deref().unwrap_or("(unknown)"))
                    )),
                )?;
            }
            Ok(())
        })
        .await
}

/// The ceremony device of a session (its `devices` row's name; platform, key and id from the session).
pub fn device_of_session(conn: &Connection, ctx: &SessionCtx) -> ApiResult<CeremonyDevice> {
    let name = devices::get(conn, &ctx.device_id)?
        .map(|d| d.name)
        .unwrap_or_default();
    Ok(CeremonyDevice {
        device_id: ctx.device_id,
        name,
        platform: ctx.platform,
        sign_alg: ctx.sign_alg,
        sign_pk: ctx.sign_pk.clone(),
    })
}
