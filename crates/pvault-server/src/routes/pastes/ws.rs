//! `GET /v1/ws` (api.md §18.5): one WebSocket per unlocked client, nudges only.
//!
//! **Before the upgrade** (on the HTTP request; gate 2 and versioning already ran as middleware, with a
//! missing `Pvault-Client` accepted on this path): RFC 6455 upgrade headers; the optional `n` query
//! parameter (≤ 32 base64url characters, otherwise unused); `Origin` absent, the web origin or the
//! pinned extension origin, else `403 csrf`; no `Authorization` header (bearer tokens only travel in
//! the first message); and for the web viewer the `__Host-pvault` cookie of a live `web` session (else
//! the session error, `401`…) plus the handshake rate limit (10 / min per session, `429`).
//!
//! **After the upgrade**: a bearer client has 10 s to send `{"t":"auth","token":…}` (else `4408`); its
//! session passes the same checks as an HTTP request from the socket's node, then the per-session
//! handshake limit (`4429`). The server answers `{"t":"ready","seq":N,"token_expires_at":ms}` and from
//! then on sends `{"t":"paste","seq":N}` and `{"t":"vault"}` nudges from the
//! [`PasteHub`](super::hub::PasteHub). Re-auth after a token refresh: another `auth` message of the
//! **same** session (another session, device or node → `4403`), answered with `ready`.
//!
//! **Session binding**, checked before every send (pings and `ready` included) and every 30 s:
//! session ended, device revoked or account not `active` → `4403`; gate 2 denies the peer IP or names
//! another node → `4403`; the newest presented token's TTL passed → `4401`. A whois outage (shim
//! unavailable or timed out) or a database error is `1013` (try again later), never a denial. Ping
//! every 30 s, close exactly 75 s after the last pong. With each ping an application frame
//! `{"t":"alive"}` (nothing else in it; orchestrator 2026-11-23, D72), after the same binding check:
//! browsers can't see pings, and their 90 s dead-socket deadline needs a frame they can see. Client messages: text ≤ 1 KiB (`1009` above),
//! binary → `1003`.
//!
//! **Sockets that never authenticate** (review 2026-11-22): every upgrade attempt and every failed
//! bearer `auth` counts in a per-node bucket (30 / min, `429` before the upgrade); at most 64 upgraded
//! sockets may wait for their `auth` at once (`503 unavailable` above that); tungstenite's buffers are
//! 4 KiB. Re-auths: at most one per 5 s, each counted against the session's request budget; more →
//! `4429`.

use std::future::poll_fn;
use std::pin::Pin;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use futures_core::Stream;
use futures_sink::Sink;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use pvault_core::device::SessionId;
use pvault_core::encoding::{AccountId, DeviceId};
use serde::Deserialize;
use serde_json::json;
use tokio::time::{Instant, interval_at, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use zeroize::Zeroizing;

use super::hub::PendingGuard;
use super::require_paste_session;
use super::store;
use crate::auth::session::{
    SessionCtx, SessionRejection, TokenTransport, TtlMode, authenticate, authenticate_ws_token,
    token_transport,
};
use crate::db::accounts::{self, AccountState};
use crate::db::{devices, sessions};
use crate::error::ApiError;
use crate::gate::NodeIdentity;
use crate::http::ratelimit::ThrottleKind;
use crate::state::AppState;

/// Close: the token's TTL passed (refresh and re-auth, or reconnect).
pub const CLOSE_TOKEN_EXPIRED: u16 = 4401;
/// Close: not allowed any more (sign in).
pub const CLOSE_NOT_ALLOWED: u16 = 4403;
/// Close: no `auth` in time.
pub const CLOSE_AUTH_TIMEOUT: u16 = 4408;
/// Close: rate limited.
pub const CLOSE_RATE_LIMITED: u16 = 4429;
/// Close: try again later (whois or database unavailable); reconnect with back-off.
pub const CLOSE_TRY_AGAIN: u16 = 1013;
/// tungstenite read and write buffer size (messages are ≤ 1 KiB).
const SOCKET_BUFFER: usize = 4096;
/// Client → server messages are at most this long (api.md §18.5).
pub const MAX_CLIENT_MESSAGE: usize = 1024;
/// Longest `n` query value.
const MAX_NONCE: usize = 32;
/// A send that doesn't complete within this ends the socket (a client that stopped reading).
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a close waits for the client's close frame.
const CLOSE_WAIT: Duration = Duration::from_secs(2);

type Ws = WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>;

fn header_has_token(h: &HeaderMap, name: header::HeaderName, token: &str) -> bool {
    h.get_all(name).iter().any(|v| {
        v.to_str()
            .is_ok_and(|s| s.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
    })
}

fn single<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a HeaderValue> {
    let mut it = h.get_all(name).iter();
    match (it.next(), it.next()) {
        (Some(v), None) => Some(v),
        _ => None,
    }
}

/// The RFC 6455 §4.2.1 checks; returns the `Sec-WebSocket-Key`.
fn upgrade_key(h: &HeaderMap) -> Option<HeaderValue> {
    if !header_has_token(h, header::CONNECTION, "upgrade")
        || !header_has_token(h, header::UPGRADE, "websocket")
        || single(h, "sec-websocket-version").map(HeaderValue::as_bytes) != Some(b"13")
    {
        return None;
    }
    let key = single(h, "sec-websocket-key")?;
    // base64 of 16 bytes: 24 characters ending in "==".
    let k = key.as_bytes();
    (k.len() == 24
        && k.ends_with(b"==")
        && k[..22]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/'))
    .then(|| key.clone())
}

/// The query: nothing, or `n=<≤ 32 base64url characters>` once.
fn query_ok(q: Option<&str>) -> bool {
    let Some(q) = q else { return true };
    if q.is_empty() {
        return true;
    }
    let mut seen = false;
    for pair in q.split('&') {
        let Some(v) = pair.strip_prefix("n=") else {
            return false;
        };
        if seen
            || v.len() > MAX_NONCE
            || !v
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
        seen = true;
    }
    true
}

/// `Origin` absent, the web viewer's or the pinned extension's (api.md §18.5 step 3).
fn origin_ok(state: &AppState, h: &HeaderMap) -> bool {
    let mut it = h.get_all(header::ORIGIN).iter();
    match (it.next(), it.next()) {
        (None, _) => true,
        (Some(o), None) => {
            let w = &state.config.webauthn;
            o.as_bytes() == w.web_origin.as_bytes()
                || w.extension_origin
                    .as_ref()
                    .is_some_and(|e| o.as_bytes() == e.as_bytes())
        }
        _ => false,
    }
}

/// The route.
pub async fn upgrade(State(state): State<AppState>, node: NodeIdentity, req: Request) -> Response {
    let (mut parts, _body) = req.into_parts();
    if let Err(e) = state
        .throttle
        .check(ThrottleKind::WsNode, &node.node_stable_id, state.now())
    {
        return e.into_response();
    }
    let Some(key) = upgrade_key(&parts.headers) else {
        return ApiError::bad_request()
            .with_message("Expected a WebSocket upgrade.")
            .into_response();
    };
    if !query_ok(parts.uri.query()) {
        return ApiError::bad_request()
            .with_details(json!({ "reason": "query" }))
            .into_response();
    }
    if !origin_ok(&state, &parts.headers) {
        return ApiError::csrf().into_response();
    }
    if parts.headers.contains_key(header::AUTHORIZATION) {
        return ApiError::bad_request()
            .with_message("Send the token in the first message, not in a header.")
            .with_details(json!({ "header": "Authorization" }))
            .into_response();
    }
    let web = match token_transport(&parts.headers) {
        Some(TokenTransport::Cookie) => {
            let ctx = match authenticate(&state, &parts, TtlMode::Strict).await {
                Ok(c) => c,
                Err(e) => {
                    return SessionRejection::new(e, Some(TokenTransport::Cookie)).into_response();
                }
            };
            crate::http::log::set_session(&parts.extensions, &ctx.session_id);
            if let Err(e) = require_paste_session(&ctx) {
                return e.into_response();
            }
            if let Err(e) = state.throttle.check(
                ThrottleKind::WsHandshake,
                &ctx.session_id.to_b64url(),
                state.now(),
            ) {
                return e.into_response();
            }
            Some(ctx)
        }
        _ => None,
    };
    let Some(on_upgrade) = parts.extensions.remove::<OnUpgrade>() else {
        tracing::error!("WebSocket upgrade without a connection to upgrade");
        return ApiError::internal().into_response();
    };
    let accept = derive_accept_key(key.as_bytes());
    let Ok(accept) = HeaderValue::from_str(&accept) else {
        return ApiError::internal().into_response();
    };
    // A bearer socket waits for its `auth` message: at most MAX_UNAUTHENTICATED of those at once.
    let pending = if web.is_none() {
        match state.paste_hub.try_pending() {
            Some(g) => Some(g),
            None => return ApiError::unavailable().into_response(),
        }
    } else {
        None
    };
    tokio::spawn(run(state, node, on_upgrade, web, pending));
    let mut r = Response::new(axum::body::Body::empty());
    *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let h = r.headers_mut();
    h.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    h.insert(header::SEC_WEBSOCKET_ACCEPT, accept);
    r
}

// --- the socket ---------------------------------------------------------------------------------------

async fn next_msg(ws: &mut Ws) -> Option<Result<Message, WsError>> {
    poll_fn(|cx| Pin::new(&mut *ws).poll_next(cx)).await
}

async fn send_inner(ws: &mut Ws, msg: Message) -> Result<(), WsError> {
    poll_fn(|cx| Pin::new(&mut *ws).poll_ready(cx)).await?;
    Pin::new(&mut *ws).start_send(msg)?;
    poll_fn(|cx| Pin::new(&mut *ws).poll_flush(cx)).await
}

/// Sends one message; `false` if the socket is gone or stuck.
async fn send(ws: &mut Ws, msg: Message) -> bool {
    matches!(timeout(SEND_TIMEOUT, send_inner(ws, msg)).await, Ok(Ok(())))
}

async fn close(ws: &mut Ws, code: u16) {
    let frame = CloseFrame {
        code: CloseCode::from(code),
        reason: "".into(),
    };
    let _ = timeout(SEND_TIMEOUT, ws.close(Some(frame))).await;
    // RFC 6455 §7.1.1: wait (briefly) for the client's close before the connection goes.
    let _ = timeout(CLOSE_WAIT, async {
        while let Some(Ok(_)) = next_msg(ws).await {}
    })
    .await;
}

/// The session the socket is bound to.
struct Binding {
    account_id: AccountId,
    session_id: SessionId,
    device_id: DeviceId,
    node_stable_id: String,
    /// TTL end of the newest token of this session presented on the socket.
    token_expires_at: i64,
}

impl Binding {
    fn new(ctx: &SessionCtx) -> Self {
        Self {
            account_id: ctx.account_id,
            session_id: ctx.session_id,
            device_id: ctx.device_id,
            node_stable_id: ctx.node.node_stable_id.clone(),
            token_expires_at: ctx.token_expires_at,
        }
    }
}

/// The close code for a refused `auth` (first or re-auth).
fn auth_close(e: &ApiError) -> u16 {
    let refreshable = e.code == "session_expired"
        && e.details
            .as_ref()
            .and_then(|d| d.get("refreshable"))
            .and_then(serde_json::Value::as_bool)
            == Some(true);
    if refreshable {
        CLOSE_TOKEN_EXPIRED
    } else if e.status == StatusCode::SERVICE_UNAVAILABLE {
        CLOSE_TRY_AGAIN
    } else {
        CLOSE_NOT_ALLOWED
    }
}

/// The session binding of api.md §18.5; `Err(close code)` when the socket must end. A whois or
/// database outage is `1013` (try again later: the client reconnects with back-off), never a
/// denial.
async fn check_binding(state: &AppState, node: &NodeIdentity, b: &Binding) -> Result<(), u16> {
    let (sid, aid, did) = (b.session_id, b.account_id, b.device_id);
    let alive = state
        .db
        .read(move |c| {
            let Some(s) = sessions::get(c, &sid)? else {
                return Ok(false);
            };
            if s.ended_at.is_some() {
                return Ok(false);
            }
            let dev_ok = devices::get_for_account(c, &aid, &did)?.is_some_and(|d| !d.is_revoked());
            let acct_ok = accounts::state(c, &aid)? == Some(AccountState::Active);
            Ok(dev_ok && acct_ok)
        })
        .await
        .map_err(|_| CLOSE_TRY_AGAIN)?;
    if !alive {
        return Err(CLOSE_NOT_ALLOWED);
    }
    match state.gate.check_ip(node.peer_ip).await {
        Ok(n) if n.node_stable_id == b.node_stable_id => {}
        Ok(_) => return Err(CLOSE_NOT_ALLOWED),
        Err(d) if d.unavailable || d.reason == "whois_timeout" => return Err(CLOSE_TRY_AGAIN),
        Err(_) => return Err(CLOSE_NOT_ALLOWED),
    }
    if state.now() >= b.token_expires_at {
        return Err(CLOSE_TOKEN_EXPIRED);
    }
    Ok(())
}

/// Every send goes through the binding check first (api.md §18.5): `Err(Some(code))` = close with
/// it, `Err(None)` = the peer is gone.
async fn send_checked(
    state: &AppState,
    node: &NodeIdentity,
    ws: &mut Ws,
    b: &Binding,
    msg: Message,
) -> Result<(), Option<u16>> {
    check_binding(state, node, b).await.map_err(Some)?;
    if send(ws, msg).await {
        Ok(())
    } else {
        Err(None)
    }
}

#[derive(Deserialize)]
struct AuthMsg {
    t: String,
    token: String,
}

/// An `auth` message's token, if the text is one.
fn parse_auth(text: &str) -> Option<Zeroizing<String>> {
    let m: AuthMsg = serde_json::from_str(text).ok()?;
    let token = Zeroizing::new(m.token);
    (m.t == "auth").then_some(token)
}

/// What the first frames of a bearer socket gave.
enum First {
    Token(Zeroizing<String>),
    Close(u16),
    Gone,
}

async fn first_auth(ws: &mut Ws) -> First {
    loop {
        match next_msg(ws).await {
            Some(Ok(Message::Text(t))) => {
                return match parse_auth(t.as_str()) {
                    Some(tok) => First::Token(tok),
                    None => First::Close(CLOSE_AUTH_TIMEOUT),
                };
            }
            Some(Ok(Message::Binary(_))) => return First::Close(1003),
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
            Some(Ok(Message::Close(_))) | None => return First::Gone,
            Some(Err(WsError::Capacity(_))) => return First::Close(1009),
            Some(Err(_)) => return First::Gone,
        }
    }
}

/// Authenticates a bearer `auth` token from the socket's node.
async fn bearer(state: &AppState, node: &NodeIdentity, token: &str) -> Result<SessionCtx, u16> {
    let ctx = authenticate_ws_token(state, node, token)
        .await
        .map_err(|e| auth_close(&e))?;
    require_paste_session(&ctx).map_err(|_| CLOSE_NOT_ALLOWED)?;
    Ok(ctx)
}

/// A failed bearer `auth` counts in the node's upgrade bucket (sockets that never authenticate).
fn count_failed_auth(state: &AppState, node: &NodeIdentity) {
    let _ = state
        .throttle
        .consume(ThrottleKind::WsNode, &node.node_stable_id, 1, state.now());
}

fn ready_msg(seq: u64, b: &Binding) -> Message {
    Message::text(
        json!({ "t": "ready", "seq": seq, "token_expires_at": b.token_expires_at }).to_string(),
    )
}

async fn seq(state: &AppState, b: &Binding) -> Result<u64, u16> {
    let aid = b.account_id;
    state
        .db
        .read(move |c| store::seq(c, &aid))
        .await
        .map_err(|_| CLOSE_TRY_AGAIN)
}

async fn run(
    state: AppState,
    node: NodeIdentity,
    on_upgrade: OnUpgrade,
    web: Option<SessionCtx>,
    pending: Option<PendingGuard>,
) {
    let upgraded = match on_upgrade.await {
        Ok(u) => u,
        Err(_) => return,
    };
    let config = WebSocketConfig::default()
        .read_buffer_size(SOCKET_BUFFER)
        .write_buffer_size(SOCKET_BUFFER)
        .max_write_buffer_size(4 * SOCKET_BUFFER)
        .max_message_size(Some(MAX_CLIENT_MESSAGE))
        .max_frame_size(Some(MAX_CLIENT_MESSAGE));
    let mut ws: Ws =
        WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(config)).await;
    let timings = state.paste_hub.timings();
    let mut shutdown = state.paste_hub.subscribe_shutdown();

    let ctx = match web {
        Some(ctx) => ctx,
        None => {
            let first = tokio::select! {
                r = timeout(timings.auth_timeout, first_auth(&mut ws)) => r,
                _ = wait_shutdown(&mut shutdown) => return close(&mut ws, 1001).await,
            };
            let token = match first {
                Err(_) => {
                    count_failed_auth(&state, &node);
                    return close(&mut ws, CLOSE_AUTH_TIMEOUT).await;
                }
                Ok(First::Gone) => return,
                Ok(First::Close(code)) => {
                    count_failed_auth(&state, &node);
                    return close(&mut ws, code).await;
                }
                Ok(First::Token(t)) => t,
            };
            let ctx = match bearer(&state, &node, &token).await {
                Ok(c) => c,
                Err(code) => {
                    if code != CLOSE_TRY_AGAIN {
                        count_failed_auth(&state, &node);
                    }
                    return close(&mut ws, code).await;
                }
            };
            drop(token);
            if state
                .throttle
                .check(
                    ThrottleKind::WsHandshake,
                    &ctx.session_id.to_b64url(),
                    state.now(),
                )
                .is_err()
            {
                return close(&mut ws, CLOSE_RATE_LIMITED).await;
            }
            ctx
        }
    };
    drop(pending);
    let mut binding = Binding::new(&ctx);
    drop(ctx);
    let reg = state
        .paste_hub
        .register_guarded(binding.account_id, binding.session_id);
    let code = serve(
        &state,
        &node,
        &mut ws,
        &mut binding,
        &reg.slot,
        timings,
        &mut shutdown,
    )
    .await;
    drop(reg);
    if let Some(code) = code {
        close(&mut ws, code).await;
    }
}

/// Resolves once the server is stopping.
async fn wait_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// The socket's main loop; returns the close code to send (`None`: the peer is gone).
async fn serve(
    state: &AppState,
    node: &NodeIdentity,
    ws: &mut Ws,
    b: &mut Binding,
    slot: &super::hub::Slot,
    timings: super::hub::WsTimings,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> Option<u16> {
    if *shutdown.borrow() {
        return Some(1001);
    }
    let seq0 = match seq(state, b).await {
        Ok(s) => s,
        Err(code) => return Some(code),
    };
    if let Err(code) = send_checked(state, node, ws, b, ready_msg(seq0, b)).await {
        return code;
    }
    let start = Instant::now();
    let mut check = interval_at(start + timings.check_every, timings.check_every);
    let mut ping = interval_at(start + timings.ping_every, timings.ping_every);
    // Exactly `pong_timeout` after the last pong (or the start), whatever the ping cadence.
    let pong_deadline = tokio::time::sleep_until(start + timings.pong_timeout);
    tokio::pin!(pong_deadline);
    let mut last_reauth: Option<Instant> = None;
    loop {
        tokio::select! {
            _ = slot.notified() => {
                let p = slot.take();
                if let Some(code) = p.close {
                    return Some(code);
                }
                if let Some(seq) = p.paste {
                    let m = Message::text(json!({ "t": "paste", "seq": seq }).to_string());
                    if let Err(code) = send_checked(state, node, ws, b, m).await {
                        return code;
                    }
                }
                if p.vault {
                    let m = Message::text(json!({ "t": "vault" }).to_string());
                    if let Err(code) = send_checked(state, node, ws, b, m).await {
                        return code;
                    }
                }
            }
            msg = next_msg(ws) => match msg {
                Some(Ok(Message::Text(t))) => {
                    let Some(token) = parse_auth(t.as_str()) else { continue };
                    drop(t);
                    // Re-auth: at most one per `reauth_every`, and each counts as a request of the
                    // session (api.md §1.8).
                    let now = Instant::now();
                    if last_reauth.is_some_and(|l| now.duration_since(l) < timings.reauth_every)
                        || state
                            .throttle
                            .check(ThrottleKind::SessionRequests, &b.session_id.to_b64url(), state.now())
                            .is_err()
                    {
                        return Some(CLOSE_RATE_LIMITED);
                    }
                    last_reauth = Some(now);
                    match bearer(state, node, &token).await {
                        Ok(ctx) if ctx.session_id == b.session_id => {
                            b.token_expires_at = ctx.token_expires_at;
                        }
                        Ok(_) => return Some(CLOSE_NOT_ALLOWED),
                        Err(code) => return Some(code),
                    }
                    drop(token);
                    let s = match seq(state, b).await {
                        Ok(s) => s,
                        Err(code) => return Some(code),
                    };
                    if let Err(code) = send_checked(state, node, ws, b, ready_msg(s, b)).await {
                        return code;
                    }
                }
                Some(Ok(Message::Binary(_))) => return Some(1003),
                Some(Ok(Message::Pong(_))) => {
                    pong_deadline.as_mut().reset(Instant::now() + timings.pong_timeout);
                }
                Some(Ok(Message::Ping(_) | Message::Frame(_))) => {}
                Some(Ok(Message::Close(_))) | None => return None,
                Some(Err(WsError::Capacity(_))) => return Some(1009),
                Some(Err(_)) => return None,
            },
            _ = check.tick() => {
                if let Err(code) = check_binding(state, node, b).await {
                    return Some(code);
                }
            }
            _ = ping.tick() => {
                if let Err(code) = send_checked(state, node, ws, b, Message::Ping(Default::default())).await {
                    return code;
                }
                // api.md §18.5: `{"t":"alive"}` with every ping, binding checked again before it.
                let alive = Message::text(json!({ "t": "alive" }).to_string());
                if let Err(code) = send_checked(state, node, ws, b, alive).await {
                    return code;
                }
            }
            _ = &mut pong_deadline => return Some(1001),
            _ = wait_shutdown(shutdown) => return Some(1001),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_and_upgrade_headers() {
        assert!(query_ok(None));
        assert!(query_ok(Some("")));
        assert!(query_ok(Some("n=abc-_09")));
        assert!(query_ok(Some(&format!("n={}", "a".repeat(32)))));
        assert!(!query_ok(Some(&format!("n={}", "a".repeat(33)))));
        assert!(!query_ok(Some("n=a&n=b")));
        assert!(!query_ok(Some("x=1")));
        assert!(!query_ok(Some("n=a+b")));
        let mut h = HeaderMap::new();
        h.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, Upgrade"),
        );
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        h.insert("sec-websocket-version", HeaderValue::from_static("13"));
        h.insert(
            "sec-websocket-key",
            HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
        );
        assert!(upgrade_key(&h).is_some());
        assert_eq!(
            derive_accept_key(b"dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        h.insert("sec-websocket-version", HeaderValue::from_static("8"));
        assert!(upgrade_key(&h).is_none());
    }

    #[test]
    fn auth_messages() {
        assert_eq!(
            parse_auth(r#"{"t":"auth","token":"pvs1.x.y"}"#)
                .as_deref()
                .map(String::as_str),
            Some("pvs1.x.y")
        );
        assert!(parse_auth(r#"{"t":"ping","token":"x"}"#).is_none());
        assert!(parse_auth("nope").is_none());
    }
}
