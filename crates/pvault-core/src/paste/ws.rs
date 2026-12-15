//! WebSocket protocol helpers (api.md §18.5), shared by every platform's socket code. The socket only
//! carries nudges: no paste content, ids, sizes or devices.
//!
//! A bearer client's first message is [`ws_auth_message`] (again after every token refresh); every
//! server message goes through [`parse_ws_message`]. Messages this version doesn't know are ignored.

use zeroize::Zeroizing;

/// The socket's path (`GET /v1/ws`, upgrade).
pub const WS_PATH: &str = "/v1/ws";
/// Close: the token's TTL passed; refresh and re-auth (or reconnect).
pub const CLOSE_TOKEN_EXPIRED: u16 = 4401;
/// Close: not allowed any more (session or device revoked, gate 2); sign in.
pub const CLOSE_NOT_ALLOWED: u16 = 4403;
/// Close: no `auth` within 10 s.
pub const CLOSE_AUTH_TIMEOUT: u16 = 4408;
/// Close: replaced by a newer socket of the same session.
pub const CLOSE_REPLACED: u16 = 4409;
/// Close: rate limited.
pub const CLOSE_RATE_LIMITED: u16 = 4429;
/// Client → server messages are at most this long (api §18.5).
pub const MAX_CLIENT_MESSAGE: usize = 1024;

/// A server message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsEvent {
    /// Authenticated (also after each re-auth): the account's paste `seq` and the presented token's
    /// expiry (ms).
    Ready {
        /// The account's paste sequence.
        seq: u64,
        /// When the presented token expires (ms).
        token_expires_at: i64,
    },
    /// The paste list changed; call `GET /v1/pastes` if `seq` is above what the client has.
    Paste {
        /// The new sequence.
        seq: u64,
    },
    /// A commit landed on one of the account's vaults; the client may sync now.
    Vault,
    /// `{"t":"alive"}`, sent with every ping (orchestrator 2026-11-23, D72): nothing to do but reset
    /// the dead-socket deadline (browsers can't see pings).
    Alive,
    /// Anything else (unknown type, missing fields, not JSON): ignored.
    Ignored,
}

/// `{"t":"auth","token":"…"}`, in a buffer wiped on drop.
pub fn ws_auth_message(token: &str) -> Zeroizing<String> {
    #[derive(serde::Serialize)]
    struct Auth<'a> {
        t: &'static str,
        token: &'a str,
    }
    // Pre-sized for the worst-case escaping, so the token is never copied by buffer growth.
    let mut out = Zeroizing::new(Vec::with_capacity(32 + token.len() * 6));
    if serde_json::to_writer(&mut *out, &Auth { t: "auth", token }).is_err() {
        return Zeroizing::new(String::new());
    }
    match core::str::from_utf8(&out) {
        Ok(s) => Zeroizing::new(s.to_owned()),
        Err(_) => Zeroizing::new(String::new()),
    }
}

/// Parses one server text frame. Never fails: anything this version doesn't understand is
/// [`WsEvent::Ignored`].
pub fn parse_ws_message(text: &str) -> WsEvent {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return WsEvent::Ignored;
    };
    let u64_of = |k: &str| v.get(k).and_then(serde_json::Value::as_u64);
    match v.get("t").and_then(serde_json::Value::as_str) {
        Some("ready") => match (
            u64_of("seq"),
            v.get("token_expires_at")
                .and_then(serde_json::Value::as_i64),
        ) {
            (Some(seq), Some(token_expires_at)) => WsEvent::Ready {
                seq,
                token_expires_at,
            },
            _ => WsEvent::Ignored,
        },
        Some("paste") => u64_of("seq").map_or(WsEvent::Ignored, |seq| WsEvent::Paste { seq }),
        Some("vault") => WsEvent::Vault,
        Some("alive") => WsEvent::Alive,
        _ => WsEvent::Ignored,
    }
}
