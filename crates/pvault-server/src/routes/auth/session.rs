//! `GET /v1/session` (row 12), `POST /v1/session/refresh` (row 13, api.md §4.8, TM-R8) and
//! `POST /v1/session/end` (row 14, §4.10). All three are "S\*": `recovery` and `needs_security_keys`
//! sessions may call them (the session extractor allows `/v1/session/*`, §4.7).

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::{StatusCode, header};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::challenge::ChallengeError;
use crate::auth::session::{self, Authed, RefreshableSession, TokenTransport};
use crate::auth::stepup;
use crate::db::sessions::EndReason;
use crate::error::{ApiError, ApiResult};
use crate::http::encoding::{ApiJson, B64};
use crate::state::AppState;

/// The session as `GET /v1/session` shows it: kind, expiries, the live step-up (`{purpose,
/// expires_at}` or `null`), account state and the caller's device and client role. No token, no
/// challenge.
pub(super) async fn get_session(State(s): State<AppState>, a: Authed) -> ApiResult<ApiJson<Value>> {
    let sid = a.session_id;
    let now = s.now();
    let aid = a.account_id;
    let min_keys = i64::from(s.config.policy.min_security_keys);
    let ceiling = s.config.policy.mp_max_age_s;
    let (stepup, account) =
        s.db.read(move |c| {
            Ok((
                stepup::current_json(c, &sid, now)?,
                crate::db::accounts::policy_view(c, &aid, min_keys, ceiling)?,
            ))
        })
        .await?;
    Ok(ApiJson(json!({
        "session_id": a.session_id.to_b64url(),
        "kind": a.kind.as_str(),
        "account_id": a.account_id.to_b64url(),
        "device_id": a.device_id.to_b64url(),
        "platform": a.platform.as_str(),
        "role": a.role.as_str(),
        "token_expires_at": a.token_expires_at,
        "absolute_expires_at": a.absolute_expires_at,
        "account_state": a.account_state.as_str(),
        "stepup": stepup,
        // install-policy §3.1, data-model §20.1 (flattened `ServerAccount` of pvault-core).
        "account_mode": account.mode,
        "mp_max_age_s": account.mp_max_age_s,
        "action_delay_s": account.action_delay_s,
        "below_key_count": account.below_key_count,
        "keys_below_authenticator_policy": account.keys_below_authenticator_policy,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RefreshReq {
    challenge: B64<32>,
    device_sig: B64<64>,
}

/// `{challenge, device_sig}` with the current token (an expired 5-min TTL is fine) → a fresh `session`
/// object; the old token stops working at once. The work is the foundation's
/// [`session::refresh`]. A `refresh` challenge that is already used means the request was processed
/// (§1.6): `409 already_processed`, so the client signs in again instead of retrying; any other refused
/// challenge or a bad signature is `401 signature_invalid`.
pub(super) async fn refresh(
    State(s): State<AppState>,
    RefreshableSession(ctx): RefreshableSession,
    ApiJson(b): ApiJson<RefreshReq>,
) -> ApiResult<Response> {
    let issued = match session::refresh(&s, &ctx, b.challenge.0, b.device_sig.0.to_vec()).await? {
        Ok(i) => i,
        Err(ChallengeError::Used) => return Err(ApiError::already_processed()),
        Err(e) => return Err(e.signature_invalid()),
    };
    Ok(issued.into_response_with(json!({})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EndReq {
    reason: String,
}

/// `{reason: "lock" | "logout"}` → 204. Ends this session only (a device sign-out is
/// `devices/{own id}/revoke`). A retry after success gets `401 session_ended`, which a client treats
/// as done. A web session's cookie is expired in the same response (`Max-Age=0`, same attributes),
/// so the browser doesn't send a dead cookie to the next sign-in (review 2026-11-13, finding 3).
pub(super) async fn end(
    State(s): State<AppState>,
    a: Authed,
    ApiJson(b): ApiJson<EndReq>,
) -> ApiResult<Response> {
    let reason = match b.reason.as_str() {
        "lock" => EndReason::Lock,
        "logout" => EndReason::Logout,
        _ => return Err(ApiError::bad_request()),
    };
    session::end(&s, &a, reason).await?;
    let mut resp = StatusCode::NO_CONTENT.into_response();
    if a.transport == TokenTransport::Cookie {
        resp.headers_mut()
            .insert(header::SET_COOKIE, session::expired_cookie());
    }
    Ok(resp)
}
