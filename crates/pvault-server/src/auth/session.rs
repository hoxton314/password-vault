//! Sessions (api.md §1.5, §2, §4.7, §4.8, §4.16).
//!
//! - Token `pvs1.<session_id b64>.<secret b64 (32 B)>`; the server stores only `SHA-256(secret)` and
//!   finds the session by that hash. Native apps, the CLI and the extension send it as
//!   `Authorization: Bearer …`; the web viewer only as the cookie `__Host-pvault` (only for `web`
//!   sessions; a cookie for any other kind, or a bearer token for a `web` session, is refused).
//! - Token TTL 5 min, refreshed with a device-login signature ([`refresh`]); absolute expiry per kind
//!   ([`absolute_expiry`]). Every request re-checks `ended_at`, device revocation, node binding,
//!   expiry and account state (revocation is immediate).
//! - [`Authed<R>`] is the extractor every session route uses (first parameter of the handler). It runs
//!   [`authenticate`], then the client-role check of `R` (`403 native_app_required`), the per-session
//!   request throttle, and stores the [`SessionCtx`] in the request extensions for later extractors
//!   ([`crate::auth::device_sig::DeviceOp`]). [`RefreshableSession`] is the variant that accepts an
//!   expired 5-min TTL (`POST /v1/session/refresh` only).
//! - A dead web cookie (review 2026-11-13, finding 3): the extractors reject with a
//!   [`SessionRejection`], which also expires `__Host-pvault` ([`expired_cookie`]) when the token came
//!   as that cookie and the answer is a `401` other than a refreshable `session_expired`;
//!   `POST /v1/session/end` expires it too. `Option<Authed>` treats a cookie-carried `401` as "no
//!   session", so session-less routes (`auth/challenge`) ignore a dead cookie.

use std::marker::PhantomData;

use axum::extract::{FromRequestParts, OptionalFromRequestParts};
use axum::response::IntoResponse;
use http::request::Parts;
use http::{HeaderValue, header};
use pvault_core::device::{DevicePublicKey, Purpose, SessionId, SignAlg};
use pvault_core::encoding::{AccountId, DeviceId, decode_b64url_array, encode_b64url};
use rusqlite::{Connection, OptionalExtension};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::challenge::{self, IssuedChallenge};
use crate::db::accounts::{self, AccountState};
use crate::db::devices::{self, RevokeReason};
use crate::db::manifests;
use crate::db::sessions::{self, EndReason, SessionKind, SessionRow};
use crate::error::{ApiError, ApiResult};
use crate::gate::NodeIdentity;
use crate::http::ratelimit::ThrottleKind;
use crate::http::role::{AnyRole, Platform, Role, RoleSet};
use crate::rng::{ServerRng, random_array};
use crate::state::AppState;

/// Token prefix.
pub const TOKEN_PREFIX: &str = "pvs1";
/// Web-viewer cookie name.
pub const COOKIE_NAME: &str = "__Host-pvault";
/// Token TTL (api.md §1.5: 5 min).
pub const TOKEN_TTL_MS: i64 = 5 * 60 * 1000;
/// `web` session absolute lifetime (OPEN-API-2: 12 h).
pub const WEB_SESSION_MS: i64 = 12 * 3600 * 1000;
/// `recovery` session absolute lifetime (api.md §4.7: 30 min).
pub const RECOVERY_SESSION_MS: i64 = 30 * 60 * 1000;
/// Header with the client's account-chain high-water mark (api.md §4.12).
pub const ACCOUNT_HWM_HEADER: &str = "pvault-account-hwm";

/// How the token arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenTransport {
    /// `Authorization: Bearer`.
    Bearer,
    /// `Cookie: __Host-pvault=`.
    Cookie,
}

/// The `Set-Cookie` that deletes the web viewer's cookie: empty value, `Max-Age=0`, the same
/// attributes as the one [`IssuedSession::set_cookie`] sets (`__Host-` needs `Secure`, `Path=/` and no
/// `Domain`).
pub fn expired_cookie() -> HeaderValue {
    HeaderValue::from_static("__Host-pvault=; Max-Age=0; Secure; HttpOnly; SameSite=Strict; Path=/")
}

/// How the request carries its token, without validating it: `Authorization` wins (as in
/// `find_token`), else a `__Host-pvault` cookie, else none.
pub fn token_transport(headers: &http::HeaderMap) -> Option<TokenTransport> {
    if headers.contains_key(header::AUTHORIZATION) {
        return Some(TokenTransport::Bearer);
    }
    let has_cookie = headers.get_all(header::COOKIE).iter().any(|v| {
        v.to_str().is_ok_and(|s| {
            s.split(';')
                .any(|c| c.trim().starts_with(&format!("{COOKIE_NAME}=")))
        })
    });
    has_cookie.then_some(TokenTransport::Cookie)
}

/// Whether a session error means the cookie that carried it is of no further use: any `401` except a
/// refreshable `session_expired` (the web viewer refreshes with the same cookie).
fn kills_cookie(e: &ApiError) -> bool {
    e.status == http::StatusCode::UNAUTHORIZED
        && !(e.code == "session_expired"
            && e.details
                .as_ref()
                .and_then(|d| d.get("refreshable"))
                .and_then(Value::as_bool)
                == Some(true))
}

/// Rejection of the session extractors: the [`ApiError`], answered with an extra [`expired_cookie`]
/// when the token came as the web cookie and the error kills it (`kills_cookie`).
#[derive(Debug)]
pub struct SessionRejection {
    /// The error.
    pub error: ApiError,
    clear_cookie: bool,
}

impl SessionRejection {
    /// `error` for a request whose token came by `transport`.
    pub fn new(error: ApiError, transport: Option<TokenTransport>) -> Self {
        let clear_cookie = transport == Some(TokenTransport::Cookie) && kills_cookie(&error);
        Self {
            error,
            clear_cookie,
        }
    }
}

impl From<ApiError> for SessionRejection {
    fn from(error: ApiError) -> Self {
        Self {
            error,
            clear_cookie: false,
        }
    }
}

impl IntoResponse for SessionRejection {
    fn into_response(self) -> axum::response::Response {
        let mut resp = self.error.into_response();
        if self.clear_cookie {
            resp.headers_mut()
                .append(header::SET_COOKIE, expired_cookie());
        }
        resp
    }
}

/// A parsed token. The secret is zeroized on drop.
struct Token {
    session_id: SessionId,
    secret: Zeroizing<[u8; 32]>,
}

fn parse_token(s: &str) -> Option<Token> {
    let mut it = s.split('.');
    let (Some(prefix), Some(sid), Some(secret), None) =
        (it.next(), it.next(), it.next(), it.next())
    else {
        return None;
    };
    if prefix != TOKEN_PREFIX {
        return None;
    }
    Some(Token {
        session_id: SessionId::from_bytes(decode_b64url_array::<16>(sid).ok()?),
        secret: Zeroizing::new(decode_b64url_array::<32>(secret).ok()?),
    })
}

fn token_hash(secret: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(secret).into()
}

/// Finds the token in the request: `Authorization: Bearer` first, else the `__Host-pvault` cookie.
fn find_token(parts: &Parts) -> ApiResult<(Token, TokenTransport)> {
    let mut auth = parts.headers.get_all(header::AUTHORIZATION).iter();
    match (auth.next(), auth.next()) {
        (Some(v), None) => {
            let t = v
                .to_str()
                .ok()
                .and_then(|s| s.strip_prefix("Bearer "))
                .and_then(parse_token)
                .ok_or_else(ApiError::unauthenticated)?;
            return Ok((t, TokenTransport::Bearer));
        }
        (Some(_), Some(_)) => return Err(ApiError::unauthenticated()),
        _ => {}
    }
    let mut found: Option<&str> = None;
    for v in parts.headers.get_all(header::COOKIE) {
        let Ok(s) = v.to_str() else { continue };
        for c in s.split(';') {
            if let Some(val) = c
                .trim()
                .strip_prefix(COOKIE_NAME)
                .and_then(|r| r.strip_prefix('='))
            {
                if found.is_some() {
                    return Err(ApiError::unauthenticated());
                }
                found = Some(val);
            }
        }
    }
    let t = found
        .and_then(parse_token)
        .ok_or_else(ApiError::unauthenticated)?;
    Ok((t, TokenTransport::Cookie))
}

/// An authenticated session, as every session route sees it.
#[derive(Debug, Clone)]
pub struct SessionCtx {
    /// Session id.
    pub session_id: SessionId,
    /// Account.
    pub account_id: AccountId,
    /// Device (for `recovery`, the recovering device).
    pub device_id: DeviceId,
    /// Kind.
    pub kind: SessionKind,
    /// Device platform.
    pub platform: Platform,
    /// Client role (from the platform).
    pub role: Role,
    /// Device `sign_alg`.
    pub sign_alg: SignAlg,
    /// Device `DeviceSignKP` public key.
    pub sign_pk: Vec<u8>,
    /// Account state.
    pub account_state: AccountState,
    /// The caller's node (the session is bound to it).
    pub node: NodeIdentity,
    /// Created, ms.
    pub created_at: i64,
    /// Token TTL end.
    pub token_expires_at: i64,
    /// Absolute end.
    pub absolute_expires_at: i64,
    /// How the token arrived.
    pub transport: TokenTransport,
    /// `last_used_at` as stored before this request.
    pub last_used_at: i64,
}

impl SessionCtx {
    /// The device's public key, parsed by the core.
    pub fn public_key(&self) -> ApiResult<DevicePublicKey> {
        DevicePublicKey::from_bytes(self.sign_alg, &self.sign_pk).map_err(|_| {
            tracing::error!("stored device key does not parse");
            ApiError::internal()
        })
    }

    /// `403 forbidden` unless the session kind is one of `kinds` (e.g. `&[SessionKind::Mp]` for the
    /// "mp" rows of api.md §8).
    pub fn require_kind(&self, kinds: &[SessionKind]) -> ApiResult<()> {
        if kinds.contains(&self.kind) {
            Ok(())
        } else {
            Err(ApiError::forbidden().with_details(json!({ "reason": "session_kind" })))
        }
    }

    /// `403 forbidden` unless the account is `active`.
    pub fn require_active(&self) -> ApiResult<()> {
        if self.account_state == AccountState::Active {
            Ok(())
        } else {
            Err(ApiError::forbidden().with_details(json!({ "reason": "account_state" })))
        }
    }
}

/// Whether the 5-min token TTL is enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtlMode {
    /// Every route but refresh.
    Strict,
    /// `POST /v1/session/refresh`: an expired TTL is fine, an absolute expiry isn't.
    AllowExpiredTtl,
}

/// Routes a `needs_security_keys` account's (non-recovery) sessions may call (api.md §4.7), plus
/// `POST /v1/auth/challenge`, which `security-keys/begin` needs for its device-op challenge, and
/// (orchestrator decision 2026-11-13) `GET /v1/devices` and `POST /v1/devices/{id}/revoke` for the
/// session's **own** device only (D54 self-revoke needs no step-up; the revoke handler refuses another
/// device's id with `403 needs_security_keys`). Step-ups stay blocked: there is no key to step up with.
/// `recovery` sessions are not subject to this list; they have their own ([`allowed_for_recovery`]).
fn allowed_in_needs_security_keys(method: &http::Method, route: &str) -> bool {
    route.starts_with("/v1/session")
        || route.starts_with("/v1/security-keys")
        || route.starts_with("/v1/ceremonies")
        || route == "/v1/auth/challenge"
        || (method == http::Method::GET && route == "/v1/devices")
        || (method == http::Method::POST && route == "/v1/devices/{id}/revoke")
        || is_read(method, route)
}

/// Routes a `recovery` session may call (api.md §4.7), plus `/v1/session/*` (refresh, end).
fn allowed_for_recovery(method: &http::Method, route: &str) -> bool {
    route == "/v1/recover/finish" || route.starts_with("/v1/session") || is_read(method, route)
}

/// `GET /v1/sync` and vault reads (`GET /v1/vaults/…`, and an attachment download, which is the
/// ciphertext of a vault item like the item reads; api.md §4.7).
fn is_read(method: &http::Method, route: &str) -> bool {
    method == http::Method::GET
        && (route == "/v1/sync"
            || route.starts_with("/v1/vaults/")
            || route == "/v1/attachments/{id}")
}

/// What one DB round trip returns about a session.
struct Loaded {
    row: SessionRow,
    platform: Platform,
    sign_alg: SignAlg,
    sign_pk: Vec<u8>,
    revoked: Option<(RevokeReason, i64)>,
    account_state: AccountState,
    chain: Option<Vec<String>>,
}

fn load(conn: &Connection, token: &Token, hwm: Option<i64>) -> ApiResult<Option<Loaded>> {
    let hash = token_hash(&token.secret);
    let Some(mut row) = sessions::get_by_token_hash(conn, &hash)? else {
        return Ok(None);
    };
    if row.session_id != token.session_id {
        return Ok(None);
    }
    let (platform, sign_alg, sign_pk, revoked) = if row.kind == SessionKind::Recovery {
        let r: Option<(String, i64, Vec<u8>, String)> = conn
            .query_row(
                "SELECT platform, sign_alg, sign_pk, state FROM recoveries
                 WHERE account_id = ?1 AND device_id = ?2 ORDER BY started_at DESC LIMIT 1",
                rusqlite::params![
                    &row.account_id.as_bytes()[..],
                    &row.device_id.as_bytes()[..]
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((p, a, pk, recovery_state)) = r else {
            return Ok(None);
        };
        // Defence in depth: a recovery session lives only while its recovery is `claimed`. Every
        // transition out of `claimed` ends the session in the same transaction; if one ever didn't,
        // the session is treated as ended here.
        if recovery_state != "claimed" && row.ended_at.is_none() {
            row.ended_at = Some(row.last_used_at);
            row.end_reason = Some(EndReason::Revoked);
        }
        let (Some(p), Some(a)) = (
            Platform::parse(&p),
            u8::try_from(a)
                .ok()
                .and_then(|c| SignAlg::from_code(c).ok()),
        ) else {
            return Ok(None);
        };
        (p, a, pk, None)
    } else {
        let Some(d) = devices::get_for_account(conn, &row.account_id, &row.device_id)? else {
            return Ok(None);
        };
        let revoked = d
            .revoked_at
            .map(|at| (d.revoke_reason.unwrap_or(RevokeReason::User), at));
        (d.platform, d.sign_alg, d.sign_pk, revoked)
    };
    let Some(account_state) = accounts::state(conn, &row.account_id)? else {
        return Ok(None);
    };
    // A device revoked by a recovery gets the account chain after its HWM (api.md §4.12).
    let chain = match (revoked, hwm) {
        (Some((RevokeReason::Recovery, _)), Some(after)) => Some(
            manifests::account_chain_after(conn, &row.account_id, after.max(0))?
                .into_iter()
                .map(|m| encode_b64url(&m.manifest))
                .collect(),
        ),
        _ => None,
    };
    Ok(Some(Loaded {
        row,
        platform,
        sign_alg,
        sign_pk,
        revoked,
        account_state,
        chain,
    }))
}

/// Validates the session of a request (no role check, no throttle, no writes). Order: token present
/// and known → transport fits the kind → device revoked (`device_revoked`, with `chain` for a
/// recovery when `Pvault-Account-Hwm` is sent) → ended (`session_ended`) → node binding
/// (`session_node_mismatch`) → absolute expiry → token TTL (`session_expired`) → account-state and
/// session-kind route restrictions (`403 forbidden`, api.md §4.7).
pub async fn authenticate(state: &AppState, parts: &Parts, mode: TtlMode) -> ApiResult<SessionCtx> {
    let node = parts
        .extensions
        .get::<NodeIdentity>()
        .cloned()
        .ok_or_else(|| {
            tracing::error!("authenticate() on a route without the gate");
            ApiError::internal()
        })?;
    let (token, transport) = find_token(parts)?;
    let hwm = parts
        .headers
        .get(ACCOUNT_HWM_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i64>().ok());
    let loaded = state
        .db
        .read(move |c| load(c, &token, hwm))
        .await?
        .ok_or_else(ApiError::unauthenticated)?;
    let row = &loaded.row;
    let now = state.now();

    // install-policy §3.10 option 34: web viewer sessions stop working when it is switched off.
    if row.kind == SessionKind::Web && !state.config.policy.feature_web_viewer {
        return Err(ApiError::feature_disabled());
    }
    match (row.kind, transport) {
        (SessionKind::Web, TokenTransport::Cookie) => {}
        (SessionKind::Web, TokenTransport::Bearer) | (_, TokenTransport::Cookie) => {
            return Err(ApiError::unauthenticated());
        }
        _ => {}
    }
    if let Some((reason, at)) = loaded.revoked {
        let mut e = ApiError::device_revoked(reason.as_str(), at);
        if let Some(chain) = loaded.chain {
            e = e.with_details(json!({ "reason": reason.as_str(), "at": at, "chain": chain }));
        }
        return Err(e);
    }
    if row.ended_at.is_some() {
        return Err(ApiError::session_ended(
            row.end_reason.map_or("ended", EndReason::as_str),
        ));
    }
    if row.node_stable_id != node.session_key(state.config.policy.peer_binding) {
        return Err(ApiError::session_node_mismatch());
    }
    if now >= row.absolute_expires_at {
        return Err(ApiError::session_expired(false));
    }
    if mode == TtlMode::Strict && now >= row.token_expires_at {
        return Err(ApiError::session_expired(true));
    }
    let route = parts
        .extensions
        .get::<axum::extract::MatchedPath>()
        .map(|m| m.as_str())
        .unwrap_or_else(|| parts.uri.path());
    if loaded.account_state == AccountState::NeedsSecurityKeys
        && row.kind != SessionKind::Recovery
        && !allowed_in_needs_security_keys(&parts.method, route)
    {
        return Err(ApiError::forbidden().with_details(json!({ "reason": "needs_security_keys" })));
    }
    if row.kind == SessionKind::Recovery && !allowed_for_recovery(&parts.method, route) {
        return Err(ApiError::forbidden().with_details(json!({ "reason": "session_kind" })));
    }
    Ok(SessionCtx {
        session_id: row.session_id,
        account_id: row.account_id,
        device_id: row.device_id,
        kind: row.kind,
        platform: loaded.platform,
        role: loaded.platform.role(),
        sign_alg: loaded.sign_alg,
        sign_pk: loaded.sign_pk,
        account_state: loaded.account_state,
        node,
        created_at: row.created_at,
        token_expires_at: row.token_expires_at,
        absolute_expires_at: row.absolute_expires_at,
        transport,
        last_used_at: row.last_used_at,
    })
}

/// [`authenticate`] for a bearer token that arrived as the WebSocket's `auth` message (api.md §18.5):
/// the same checks as a `GET /v1/ws` request carrying `Authorization: Bearer <token>` from `node`
/// (kind restrictions included: a `recovery` session or a `needs_security_keys` account is refused).
pub async fn authenticate_ws_token(
    state: &AppState,
    node: &NodeIdentity,
    token: &str,
) -> ApiResult<SessionCtx> {
    let (mut parts, ()) = http::Request::builder()
        .method(http::Method::GET)
        .uri("/v1/ws")
        .body(())
        .map_err(|_| ApiError::internal())?
        .into_parts();
    let value = Zeroizing::new(format!("Bearer {token}"));
    let mut v = HeaderValue::from_str(&value).map_err(|_| ApiError::unauthenticated())?;
    v.set_sensitive(true);
    parts.headers.insert(header::AUTHORIZATION, v);
    parts.extensions.insert(node.clone());
    authenticate(state, &parts, TtlMode::Strict).await
}

async fn extract(
    state: &AppState,
    parts: &mut Parts,
    mode: TtlMode,
    roles: crate::http::role::Roles,
) -> ApiResult<SessionCtx> {
    let ctx = authenticate(state, parts, mode).await?;
    crate::http::log::set_session(&parts.extensions, &ctx.session_id);
    roles.check(ctx.role)?;
    state.throttle.check(
        ThrottleKind::SessionRequests,
        &ctx.session_id.to_b64url(),
        state.now(),
    )?;
    let now = state.now();
    if now - ctx.last_used_at >= devices::LAST_SEEN_RESOLUTION_MS {
        let (sid, did, node, kind) = (
            ctx.session_id,
            ctx.device_id,
            ctx.node.node_stable_id.clone(),
            ctx.kind,
        );
        state
            .db
            .write(move |c| {
                sessions::touch(c, &sid, now)?;
                if kind != SessionKind::Recovery {
                    devices::touch_last_seen(c, &did, now, &node)?;
                }
                Ok(())
            })
            .await?;
    }
    parts.extensions.insert(ctx.clone());
    Ok(ctx)
}

/// Extractor: a valid session whose client role is in `R` (default: any role). Put it **first** in the
/// handler's parameters so its checks run before body parsing.
#[derive(Debug, Clone)]
pub struct Authed<R: RoleSet = AnyRole>(pub SessionCtx, PhantomData<R>);

impl<R: RoleSet> Authed<R> {
    /// The session.
    pub fn ctx(&self) -> &SessionCtx {
        &self.0
    }
}

impl<R: RoleSet> std::ops::Deref for Authed<R> {
    type Target = SessionCtx;
    fn deref(&self) -> &SessionCtx {
        &self.0
    }
}

impl<R: RoleSet> FromRequestParts<AppState> for Authed<R> {
    type Rejection = SessionRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let transport = token_transport(&parts.headers);
        extract(state, parts, TtlMode::Strict, R::ALLOWED)
            .await
            .map(|c| Authed(c, PhantomData))
            .map_err(|e| SessionRejection::new(e, transport))
    }
}

/// `Option<Authed<R>>`: `None` when the request carries no token at all (no `Authorization`, no
/// `__Host-pvault` cookie) **or only a cookie that fails with a `401`** (a dead web cookie is ignored,
/// review 2026-11-13 finding 3); otherwise exactly [`Authed`]'s checks and errors. For routes that
/// work without a session.
impl<R: RoleSet> OptionalFromRequestParts<AppState> for Authed<R> {
    type Rejection = SessionRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Option<Self>, Self::Rejection> {
        let Some(transport) = token_transport(&parts.headers) else {
            return Ok(None);
        };
        match <Self as FromRequestParts<AppState>>::from_request_parts(parts, state).await {
            Ok(a) => Ok(Some(a)),
            Err(r)
                if transport == TokenTransport::Cookie
                    && r.error.status == http::StatusCode::UNAUTHORIZED =>
            {
                Ok(None)
            }
            Err(r) => Err(r),
        }
    }
}

/// Extractor for `POST /v1/session/refresh`: like [`Authed`] (any role) but an expired 5-min token
/// TTL is accepted; ended and absolutely expired sessions are not.
#[derive(Debug, Clone)]
pub struct RefreshableSession(pub SessionCtx);

impl FromRequestParts<AppState> for RefreshableSession {
    type Rejection = SessionRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let transport = token_transport(&parts.headers);
        extract(
            state,
            parts,
            TtlMode::AllowExpiredTtl,
            crate::http::role::Roles::ANY,
        )
        .await
        .map(RefreshableSession)
        .map_err(|e| SessionRejection::new(e, transport))
    }
}

// --- issuing -----------------------------------------------------------------------------------------

/// `absolute_expires_at` for a new session (api.md §4.7): `mp`/`unlock` →
/// `last_mp_login_at + mp_max_age_s`; `web` → `now + 12 h`; `recovery` → `now + 30 min`.
pub fn absolute_expiry(
    kind: SessionKind,
    now: i64,
    last_mp_login_at: i64,
    mp_max_age_s: i64,
) -> i64 {
    absolute_expiry_with(kind, now, last_mp_login_at, mp_max_age_s, WEB_SESSION_MS)
}

/// [`absolute_expiry`] with the web session length of the install policy (option 22,
/// `policy.sessions.web_max`).
pub fn absolute_expiry_with(
    kind: SessionKind,
    now: i64,
    last_mp_login_at: i64,
    mp_max_age_s: i64,
    web_session_ms: i64,
) -> i64 {
    match kind {
        SessionKind::Mp | SessionKind::Unlock => {
            last_mp_login_at.saturating_add(mp_max_age_s.saturating_mul(1000))
        }
        SessionKind::Web => now + web_session_ms,
        SessionKind::Recovery => now + RECOVERY_SESSION_MS,
    }
}

/// What a new session is for.
#[derive(Debug, Clone)]
pub struct NewSession {
    /// Account.
    pub account_id: AccountId,
    /// Device (for `recovery`, the recovering device).
    pub device_id: DeviceId,
    /// Kind.
    pub kind: SessionKind,
    /// The node it is bound to.
    pub node_stable_id: String,
    /// From [`absolute_expiry`].
    pub absolute_expires_at: i64,
    /// `account_state` reported in the response.
    pub account_state: AccountState,
}

/// A freshly issued (or refreshed) session: the `session` object of api.md §2. The token is
/// zeroized on drop and never logged.
pub struct IssuedSession {
    /// Session id.
    pub session_id: SessionId,
    token: Zeroizing<String>,
    /// Kind.
    pub kind: SessionKind,
    /// Token TTL end.
    pub token_expires_at: i64,
    /// Absolute end.
    pub absolute_expires_at: i64,
    /// `next_challenge` (purpose `refresh`).
    pub next_challenge: IssuedChallenge,
    /// Account state.
    pub account_state: AccountState,
}

impl std::fmt::Debug for IssuedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedSession")
            .field("session_id", &self.session_id)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl IssuedSession {
    /// The bearer token (only to put in the response).
    pub fn token(&self) -> &str {
        &self.token
    }

    /// The `session` JSON object (api.md §2). `token` is omitted for `web` sessions (cookie instead,
    /// [`Self::set_cookie`]).
    pub fn to_json(&self) -> Value {
        let mut v = json!({
            "session_id": self.session_id.to_b64url(),
            "kind": self.kind.as_str(),
            "token_expires_at": self.token_expires_at,
            "absolute_expires_at": self.absolute_expires_at,
            "next_challenge": encode_b64url(&self.next_challenge.challenge),
            "account_state": self.account_state.as_str(),
        });
        if self.kind != SessionKind::Web {
            v["token"] = Value::String(self.token.to_string());
        }
        v
    }

    /// `Set-Cookie` for a `web` session (`Secure; HttpOnly; SameSite=Strict; Path=/`), `None` for
    /// other kinds.
    pub fn set_cookie(&self) -> Option<HeaderValue> {
        if self.kind != SessionKind::Web {
            return None;
        }
        HeaderValue::from_str(&format!(
            "{COOKIE_NAME}={}; Secure; HttpOnly; SameSite=Strict; Path=/",
            self.token.as_str()
        ))
        .ok()
    }

    /// A 200 JSON response `{ "session": … , extra fields }` with the cookie set for `web`. `extra` must
    /// be a JSON object (or `null`).
    pub fn into_response_with(self, extra: Value) -> axum::response::Response {
        let mut body = match extra {
            Value::Object(m) => Value::Object(m),
            _ => json!({}),
        };
        body["session"] = self.to_json();
        let mut resp = crate::http::encoding::json_response(http::StatusCode::OK, &body);
        if let Some(c) = self.set_cookie() {
            resp.headers_mut().insert(header::SET_COOKIE, c);
        }
        resp
    }
}

fn new_token(
    rng: &dyn ServerRng,
    session_id: &SessionId,
) -> ApiResult<(Zeroizing<String>, [u8; 32])> {
    let secret = Zeroizing::new(random_array::<32>(rng)?);
    let token = Zeroizing::new(format!(
        "{TOKEN_PREFIX}.{}.{}",
        session_id.to_b64url(),
        encode_b64url(secret.as_ref())
    ));
    Ok((token, token_hash(&secret)))
}

/// Creates a session row and its first `next_challenge` (call inside the transaction that also does
/// the rest of the login/sign-up/enrolment).
pub fn create(
    conn: &Connection,
    rng: &dyn ServerRng,
    now: i64,
    new: &NewSession,
) -> ApiResult<IssuedSession> {
    let session_id = SessionId::from_bytes(random_array::<16>(rng)?);
    let (token, hash) = new_token(rng, &session_id)?;
    let token_expires_at = (now + TOKEN_TTL_MS).min(new.absolute_expires_at);
    sessions::insert(
        conn,
        &SessionRow {
            session_id,
            account_id: new.account_id,
            device_id: new.device_id,
            kind: new.kind,
            node_stable_id: new.node_stable_id.clone(),
            created_at: now,
            last_used_at: now,
            token_expires_at,
            absolute_expires_at: new.absolute_expires_at,
            stepup_at: None,
            stepup_purpose: None,
            stepup_credential: None,
            stepup_target: None,
            ended_at: None,
            end_reason: None,
        },
        &hash,
    )?;
    let next_challenge = challenge::issue(
        conn,
        rng,
        now,
        &new.account_id,
        &new.device_id,
        Purpose::Refresh,
    )?;
    Ok(IssuedSession {
        session_id,
        token,
        kind: new.kind,
        token_expires_at,
        absolute_expires_at: new.absolute_expires_at,
        next_challenge,
        account_state: new.account_state,
    })
}

/// `POST /v1/session/refresh` core (api.md §4.8): consumes the `refresh` challenge, verifies the
/// device-login signature (zero `auth_key_hash`) with the session device's key, then replaces the
/// token (the old one stops working at once) and issues a new `next_challenge`.
///
/// A refused challenge comes back as the inner `Err(ChallengeError)` so the route can tell a retry
/// (`Used` → `409 already_processed`, api.md §1.6) from a bad request; every other refused challenge
/// and a bad signature count toward **this session's** block
/// ([`crate::auth::device_sig::record_session_devsig_failure`]), never the device's session-less
/// `(device, node)` counters, so failed unlocks from elsewhere can't stop a live session refreshing
/// (review 2026-11-13, finding 1); a bad signature is `401 signature_invalid`.
pub async fn refresh(
    state: &AppState,
    ctx: &SessionCtx,
    challenge_bytes: [u8; 32],
    device_sig: Vec<u8>,
) -> ApiResult<Result<IssuedSession, challenge::ChallengeError>> {
    let pk = ctx.public_key()?;
    let ctx = ctx.clone();
    let rng = state.rng.clone();
    let now = state.now();
    state
        .db
        .write_always(move |c| {
            crate::auth::device_sig::check_session_devsig_blocked(c, &ctx.session_id, now)?;
            let ok = crate::auth::device_sig::consume_and_verify_dl(
                c,
                now,
                &crate::auth::device_sig::DlParams {
                    purpose: Purpose::Refresh,
                    account_id: ctx.account_id,
                    device_id: ctx.device_id,
                    sign_alg: ctx.sign_alg,
                    public_key: &pk,
                    auth_key: None,
                },
                &challenge_bytes,
                &device_sig,
            )?;
            match ok {
                Ok(()) => {}
                Err(crate::auth::device_sig::DlError::Challenge(
                    e @ challenge::ChallengeError::Used,
                )) => return Ok(Err(e)),
                Err(crate::auth::device_sig::DlError::Challenge(e)) => {
                    crate::auth::device_sig::record_session_devsig_failure(
                        c,
                        &ctx.session_id,
                        now,
                    )?;
                    return Ok(Err(e));
                }
                Err(crate::auth::device_sig::DlError::Signature) => {
                    crate::auth::device_sig::record_session_devsig_failure(
                        c,
                        &ctx.session_id,
                        now,
                    )?;
                    return Err(ApiError::signature_invalid());
                }
            }
            // Re-read inside the transaction: the session may have ended meanwhile.
            let row = sessions::get(c, &ctx.session_id)?.ok_or_else(ApiError::unauthenticated)?;
            if let Some(r) = row.end_reason {
                return Err(ApiError::session_ended(r.as_str()));
            }
            if now >= row.absolute_expires_at {
                return Err(ApiError::session_expired(false));
            }
            let (token, hash) = new_token(rng.as_ref(), &ctx.session_id)?;
            let token_expires_at = (now + TOKEN_TTL_MS).min(row.absolute_expires_at);
            sessions::rotate_token(c, &ctx.session_id, &hash, token_expires_at, now)?;
            let next_challenge = challenge::issue(
                c,
                rng.as_ref(),
                now,
                &ctx.account_id,
                &ctx.device_id,
                Purpose::Refresh,
            )?;
            Ok(Ok(IssuedSession {
                session_id: ctx.session_id,
                token,
                kind: row.kind,
                token_expires_at,
                absolute_expires_at: row.absolute_expires_at,
                next_challenge,
                account_state: accounts::state(c, &ctx.account_id)?.unwrap_or(ctx.account_state),
            }))
        })
        .await
}

/// Ends the session (`POST /v1/session/end`, lock / logout).
pub async fn end(state: &AppState, ctx: &SessionCtx, reason: EndReason) -> ApiResult<()> {
    let sid = ctx.session_id;
    let now = state.now();
    state
        .db
        .write(move |c| sessions::end(c, &sid, now, reason))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_format() {
        let t = format!(
            "pvs1.{}.{}",
            encode_b64url(&[1u8; 16]),
            encode_b64url(&[2u8; 32])
        );
        let p = parse_token(&t).unwrap();
        assert_eq!(p.session_id.as_bytes(), &[1u8; 16]);
        assert_eq!(*p.secret, [2u8; 32]);
        for bad in [
            "pvs2.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "pvs1.AAAAAAAAAAAAAAAAAAAAAA",
            "pvs1.AAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "",
        ] {
            assert!(parse_token(bad).is_none(), "{bad}");
        }
        assert!(parse_token(&format!("{t}.x")).is_none());
    }

    #[test]
    fn route_restrictions() {
        use http::Method;
        assert!(allowed_in_needs_security_keys(
            &Method::POST,
            "/v1/security-keys/begin"
        ));
        assert!(allowed_in_needs_security_keys(
            &Method::GET,
            "/v1/vaults/{vault_id}/items"
        ));
        assert!(!allowed_in_needs_security_keys(
            &Method::POST,
            "/v1/vaults/{vault_id}/commit"
        ));
        assert!(allowed_in_needs_security_keys(&Method::GET, "/v1/devices"));
        assert!(allowed_in_needs_security_keys(
            &Method::POST,
            "/v1/devices/{id}/revoke"
        ));
        assert!(!allowed_in_needs_security_keys(
            &Method::PATCH,
            "/v1/devices/{id}"
        ));
        assert!(!allowed_in_needs_security_keys(
            &Method::POST,
            "/v1/stepup/begin"
        ));
        assert!(allowed_for_recovery(&Method::POST, "/v1/recover/finish"));
        assert!(allowed_for_recovery(&Method::GET, "/v1/sync"));
        assert!(allowed_in_needs_security_keys(
            &Method::GET,
            "/v1/attachments/{id}"
        ));
        assert!(!allowed_in_needs_security_keys(
            &Method::DELETE,
            "/v1/attachments/{id}"
        ));
        assert!(!allowed_for_recovery(
            &Method::POST,
            "/v1/vaults/{vault_id}/commit"
        ));
        assert!(!allowed_for_recovery(&Method::GET, "/v1/audit"));
    }
}
