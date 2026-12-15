//! Idempotency keys (api.md §1.6, CR-14).
//!
//! `Idempotency-Key: <22-char base64url of 16 random bytes>` **may** be sent on any non-GET request and
//! **must** be sent on commits, attachment creation and every device-op endpoint. Install per route:
//!
//! ```ignore
//! .route("/v1/vaults/{vault_id}/commit",
//!        post(commit)
//!            .layer(DefaultBodyLimit::max(limits::BODY_COMMIT))
//!            .layer(axum::middleware::from_fn(idempotency::required::<{ limits::BODY_COMMIT }>)))
//! ```
//!
//! The middleware runs **after authentication** (it validates the session itself; requests without a
//! valid session pass through untouched, so the handler's own extractor answers them) and is scoped
//! to `(key, account)`. The request hash covers method, path + query, the device-op headers
//! (`Pvault-Challenge`, `Pvault-Device-Sig`) and the exact body bytes, so a replay must carry the
//! original device signature. Same key + same hash → the stored response (status and body); same key +
//! different hash → 422 `idempotency_mismatch`. Only 2xx responses are stored, for 24 h. Requests with
//! the same `(key, account)` are serialised, so a concurrent duplicate waits and then gets the stored
//! response.
//!
//! **Never** install it on a session-creating endpoint (`signup/finish`, `auth/login`, `auth/unlock`,
//! `enrol/finish`, `session/refresh`, `recover/start`, `recover/finish`): their responses carry tokens;
//! they rely on single-use challenges and answer a retry with `409 already_processed`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

use axum::body::Body;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use pvault_core::encoding::{AccountId, decode_b64url_array};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::auth::session::{SessionCtx, TtlMode, authenticate};
use crate::db::idempotency::{self as store, StoredResponse};
use crate::error::ApiError;
use crate::http::encoding::JSON_CONTENT_TYPE;
use crate::http::limits::BODY_DEFAULT;
use crate::http::ratelimit::ThrottleKind;
use crate::http::role::{RoleSet, Roles};
use crate::state::AppState;

/// The request header.
pub const IDEMPOTENCY_HEADER: &str = "idempotency-key";
/// Largest response body stored.
const MAX_STORED_RESPONSE: usize = 1 << 20;

type LockMap = HashMap<(AccountId, String), Weak<tokio::sync::Mutex<()>>>;

/// Per-`(account, key)` async locks.
#[derive(Debug, Default)]
pub struct KeyLocks {
    locks: Mutex<LockMap>,
}

impl KeyLocks {
    async fn lock(&self, account: AccountId, key: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let m = {
            let mut map = self.locks.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, w| w.strong_count() > 0);
            let k = (account, key.to_owned());
            match map.get(&k).and_then(Weak::upgrade) {
                Some(m) => m,
                None => {
                    let m = Arc::new(tokio::sync::Mutex::new(()));
                    map.insert(k, Arc::downgrade(&m));
                    m
                }
            }
        };
        m.lock_owned().await
    }
}

/// Middleware: the key is **required** (400 `bad_request` without it). `LIMIT` is the route's body
/// limit (use the constant passed to `DefaultBodyLimit`).
pub async fn required<const LIMIT: usize>(req: Request, next: Next) -> Response {
    handle(req, next, LIMIT, true, Precheck::NONE).await
}

/// Middleware: the key is optional.
pub async fn optional<const LIMIT: usize>(req: Request, next: Next) -> Response {
    handle(req, next, LIMIT, false, Precheck::NONE).await
}

/// [`required`] for a route with a large body (audit run 1, C4): before the body is read, the
/// session's role must be in `R` (the route's own `Authed<R>`), the per-session request throttle
/// must allow it, and on a device-op route (`DEVICE_OP`) the session's signed requests must not be
/// blocked. So a session that may not call the route (a web viewer, an extension, a throttled or
/// blocked one) gets nothing buffered. The handler's extractors check all of it again.
pub async fn required_checked<const LIMIT: usize, R: RoleSet, const DEVICE_OP: bool>(
    req: Request,
    next: Next,
) -> Response {
    let pre = Precheck {
        roles: Some(R::ALLOWED),
        device_op: DEVICE_OP,
    };
    handle(req, next, LIMIT, true, pre).await
}

/// [`optional`] with the checks of [`required_checked`] (when a key is sent; without one the body
/// isn't buffered here).
pub async fn optional_checked<const LIMIT: usize, R: RoleSet, const DEVICE_OP: bool>(
    req: Request,
    next: Next,
) -> Response {
    let pre = Precheck {
        roles: Some(R::ALLOWED),
        device_op: DEVICE_OP,
    };
    handle(req, next, LIMIT, false, pre).await
}

/// What [`handle`] checks before it reads the body (see [`required_checked`]).
#[derive(Debug, Clone, Copy)]
struct Precheck {
    roles: Option<Roles>,
    device_op: bool,
}

impl Precheck {
    const NONE: Self = Self {
        roles: None,
        device_op: false,
    };
}

/// The [`AppState::body_budget`] MiB a body of at most `limit` bytes (declared `declared`) holds.
fn budget_mib(declared: Option<u64>, limit: usize) -> u32 {
    let n = declared.map_or(limit as u64, |d| d.min(limit as u64));
    u32::try_from(n.div_ceil(1 << 20).max(1)).unwrap_or(u32::MAX)
}

/// Validates the header value: base64url of exactly 16 bytes (22 characters).
pub fn parse_key(v: &HeaderValue) -> Option<String> {
    let s = v.to_str().ok()?;
    (s.len() == 22 && decode_b64url_array::<16>(s).is_ok()).then(|| s.to_owned())
}

/// The [`Precheck`] of a route ([`required_checked`]): role, the per-session request throttle, the
/// session's device-signature block.
async fn precheck(state: &AppState, ctx: &SessionCtx, pre: Precheck) -> Result<(), ApiError> {
    let Some(roles) = pre.roles else {
        return Ok(());
    };
    roles.check(ctx.role)?;
    // Not counted here: the handler's own `Authed` extractor counts the request.
    state.throttle.peek(
        ThrottleKind::SessionRequests,
        &ctx.session_id.to_b64url(),
        state.now(),
    )?;
    if pre.device_op {
        let (sid, now) = (ctx.session_id, state.now());
        state
            .db
            .read(move |c| crate::auth::device_sig::check_session_devsig_blocked(c, &sid, now))
            .await?;
    }
    Ok(())
}

fn request_hash(parts: &http::request::Parts, body: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut field = |b: &[u8]| {
        h.update(u64::try_from(b.len()).unwrap_or(u64::MAX).to_be_bytes());
        h.update(b);
    };
    field(parts.method.as_str().as_bytes());
    field(
        parts
            .uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("")
            .as_bytes(),
    );
    for name in [
        crate::auth::device_sig::CHALLENGE_HEADER,
        crate::auth::device_sig::SIGNATURE_HEADER,
    ] {
        let vals: Vec<&[u8]> = parts
            .headers
            .get_all(name)
            .iter()
            .map(HeaderValue::as_bytes)
            .collect();
        field(&vals.concat());
    }
    field(body);
    h.finalize().into()
}

async fn handle(req: Request, next: Next, limit: usize, required: bool, pre: Precheck) -> Response {
    let Some(state) = req.extensions().get::<AppState>().cloned() else {
        return ApiError::internal().into_response();
    };
    let mut vals = req.headers().get_all(IDEMPOTENCY_HEADER).iter();
    let key = match (vals.next(), vals.next()) {
        // Audit run 2, D105 (i): without a key there is nothing to replay or store, but a body
        // over the default limit is still buffered by the handler, so it goes through the same
        // checks and holds its share of the body budget.
        (None, _) if !required && limit <= BODY_DEFAULT => return next.run(req).await,
        (None, _) if !required => None,
        (Some(v), None) => match parse_key(v) {
            Some(k) => Some(k),
            None => return bad_key(),
        },
        _ => return bad_key(),
    };
    let (parts, body) = req.into_parts();
    // Authentication first; a failure is answered by the handler's own extractor.
    let ctx = match authenticate(&state, &parts, TtlMode::Strict).await {
        Ok(ctx) => ctx,
        Err(_) => return next.run(Request::from_parts(parts, body)).await,
    };
    let account = ctx.account_id;
    // Audit run 1, C4: the cheap checks of the handler's own extractors, before the body is read.
    if let Err(e) = precheck(&state, &ctx, pre).await {
        return e.into_response();
    }
    let declared = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > limit as u64) {
        return ApiError::too_large().into_response();
    }
    // A body over the default limit holds part of the server-wide budget until the request ends
    // (the declared length, or the route's limit without one), so concurrent large bodies can't
    // exhaust the container's memory; over budget → 429 with a retry.
    let _budget = if limit > BODY_DEFAULT {
        match state
            .body_budget
            .clone()
            .try_acquire_many_owned(budget_mib(declared, limit))
        {
            Ok(p) => Some(p),
            Err(_) => {
                tracing::warn!("request body budget exhausted");
                return ApiError::rate_limited(5).into_response();
            }
        }
    } else {
        None
    };
    let Some(key) = key else {
        // The handler reads the body itself; the permit is held until it has answered.
        return next.run(Request::from_parts(parts, body)).await;
    };
    let bytes = match axum::body::to_bytes(body, limit).await {
        Ok(b) => b,
        Err(_) => return ApiError::too_large().into_response(),
    };
    let hash = request_hash(&parts, &bytes);

    let _guard = state.idempotency_locks.lock(account, &key).await;
    let now = state.now();
    let k = key.clone();
    let stored = match state
        .db
        .read(move |c| store::get(c, &k, &account, now))
        .await
    {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    if let Some(s) = stored {
        if s.request_hash != hash {
            return ApiError::idempotency_mismatch().into_response();
        }
        return replay(&s);
    }

    let resp = next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await;
    if !resp.status().is_success() {
        return resp;
    }
    let (rparts, rbody) = resp.into_parts();
    let rbytes = match axum::body::to_bytes(rbody, MAX_STORED_RESPONSE).await {
        Ok(b) => b,
        Err(_) => {
            tracing::error!("idempotent response too large to store");
            return ApiError::internal().into_response();
        }
    };
    let s = StoredResponse {
        request_hash: hash,
        status: rparts.status.as_u16(),
        response: rbytes.to_vec(),
        created_at: now,
    };
    if let Err(e) = state
        .db
        .write(move |c| store::put(c, &key, &account, &s))
        .await
    {
        // The operation itself succeeded; a retry would re-run it, which the operation's own checks
        // (revision CAS, single-use challenge) make safe.
        tracing::warn!(code = e.code, "could not store the idempotent response");
    }
    Response::from_parts(rparts, Body::from(rbytes))
}

fn bad_key() -> Response {
    ApiError::bad_request()
        .with_message("Missing or malformed Idempotency-Key header.")
        .with_details(json!({ "header": "Idempotency-Key" }))
        .into_response()
}

fn replay(s: &StoredResponse) -> Response {
    let mut r = Response::new(Body::from(s.response.clone()));
    *r.status_mut() = StatusCode::from_u16(s.status).unwrap_or(StatusCode::OK);
    if !s.response.is_empty() {
        r.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(JSON_CONTENT_TYPE),
        );
    }
    r.headers_mut()
        .insert("pvault-idempotent-replay", HeaderValue::from_static("1"));
    r
}
