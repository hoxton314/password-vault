//! `POST /v1/prelogin` (row 6, api.md §4.1, TM-R1) and `POST /v1/auth/challenge` (row 7, §4.2).

use axum::extract::State;
use pvault_core::device::Purpose;
use pvault_core::encoding::{AccountId, DeviceId, encode_b64url};
use pvault_core::kdf::{normalize_username, prelogin_decoy};
use pvault_core::secret::SecretArray;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::challenge;
use crate::auth::session::{Authed, SessionRejection};
use crate::db::{accounts, devices, meta};
use crate::error::{ApiError, ApiResult};
use crate::gate::NodeIdentity;
use crate::http::encoding::ApiJson;
use crate::http::ratelimit::ThrottleKind;
use crate::http::role::Platform;
use crate::routes::signup_webauthn::{ceremony, store as webauthn_store};
use crate::state::AppState;
use crate::webauthn::RelyingParty;

/// Longest raw `username` looked at (bytes, before normalising). The stored form is ≤ 64 ASCII
/// characters (data-model §5.2); this only bounds the work on garbage input.
const USERNAME_RAW_MAX: usize = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PreloginReq {
    username: String,
}

/// data-model §5.2: lower-case NFC, `[a-z0-9._-]{3,64}`.
pub(super) fn valid_username(u: &str) -> bool {
    (3..=64).contains(&u.len())
        && u.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// `{username}` → `{account_id, kdf_params}`. An unknown username gets the decoy of crypto.md §2.4
/// (core `prelogin_decoy`): same shape, and the same work on both paths (the decoy is always derived,
/// the account always looked up). A name that can't be a username (format of data-model §5.2) is
/// `400`: that says nothing about which accounts exist.
pub(super) async fn prelogin(
    State(s): State<AppState>,
    node: NodeIdentity,
    ApiJson(b): ApiJson<PreloginReq>,
) -> ApiResult<ApiJson<Value>> {
    s.throttle
        .check(ThrottleKind::Prelogin, &node.node_stable_id, s.now())?;
    if b.username.len() > USERNAME_RAW_MAX {
        return Err(ApiError::bad_request());
    }
    let username = normalize_username(&b.username);
    if !valid_username(&username) {
        return Err(ApiError::bad_request());
    }
    let (account_id, kdf_params) =
        s.db.read(move |c| {
            let secret = meta::decoy_secret(c)?.ok_or_else(|| {
                tracing::error!("decoy_secret missing");
                ApiError::internal()
            })?;
            let decoy = prelogin_decoy(&SecretArray::from_array(secret), &username);
            Ok(match accounts::get_by_username(c, &username)? {
                Some(a) => (a.account_id, a.kdf_params),
                None => (decoy.account_id, decoy.kdf_params.to_bytes()),
            })
        })
        .await?;
    Ok(ApiJson(json!({
        "account_id": account_id.to_b64url(),
        "kdf_params": encode_b64url(&kdf_params),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ChallengeReq {
    account_id: AccountId,
    device_id: DeviceId,
    purpose: String,
}

/// `{account_id, device_id, purpose}` → `{challenge, expires_at, ceremony?}`.
///
/// - Purposes: `login`, `unlock`, `refresh` (gate only; crypto §8.1 table: `refresh` is the fallback
///   when a client lost its `next_challenge`) and `op` (session required, bound to the session's own
///   account and device). `enrol`, `signup` and `recover` challenges come from their own endpoints:
///   `400`.
/// - Unknown account or device: a well-formed challenge that can never verify (no enumeration).
/// - `login` for a `web` device (not revoked) also returns a `login` ceremony bound to the device and
///   this challenge (D5a, D43). Other devices and unknown ids get none.
pub(super) async fn auth_challenge(
    State(s): State<AppState>,
    session: Result<Authed, SessionRejection>,
    node: NodeIdentity,
    ApiJson(b): ApiJson<ChallengeReq>,
) -> Result<ApiJson<Value>, SessionRejection> {
    s.throttle
        .check(ThrottleKind::Challenge, &node.node_stable_id, s.now())?;
    let purpose = Purpose::from_name(&b.purpose).ok_or_else(ApiError::bad_request)?;
    match purpose {
        // Session-less purposes ignore whatever token the request carries, so a dead web cookie
        // can't block the next sign-in (review 2026-11-13, finding 3).
        Purpose::Login | Purpose::Unlock | Purpose::Refresh => {}
        Purpose::Op => {
            // The session's own error (with the expiring cookie for a dead web cookie), so a web
            // viewer still learns that a refresh would do.
            let a = session?;
            if a.account_id != b.account_id || a.device_id != b.device_id {
                return Err(ApiError::bad_request()
                    .with_message("An op challenge is for the session's own device.")
                    .into());
            }
        }
        Purpose::Enrol | Purpose::Signup | Purpose::Recover => {
            return Err(ApiError::bad_request().into());
        }
    }
    let now = s.now();
    let rng = s.rng.clone();
    let rp = RelyingParty::from_config(&s.config)?;
    let (issued, created) =
        s.db.write(move |c| {
            let issued =
                challenge::issue(c, rng.as_ref(), now, &b.account_id, &b.device_id, purpose)?;
            let mut created = None;
            // A web device whose account has no key left (needs_security_keys) gets no ceremony;
            // its login then fails with `403 webauthn_required`.
            if purpose == Purpose::Login
                && let Some(d) = devices::get_for_account(c, &b.account_id, &b.device_id)?
                && d.platform == Platform::Web
                && !d.is_revoked()
                && !webauthn_store::list_credentials(c, &b.account_id)?.is_empty()
            {
                created = Some(ceremony::begin_web_login(
                    c,
                    &rp,
                    rng.as_ref(),
                    now,
                    &d,
                    &issued.challenge,
                    &node,
                )?);
            }
            Ok((issued, created))
        })
        .await?;
    let mut out = json!({
        "challenge": encode_b64url(&issued.challenge),
        "expires_at": issued.expires_at,
    });
    if let Some(c) = created {
        out["ceremony"] = c.to_json();
    }
    Ok(ApiJson(out))
}
