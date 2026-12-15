//! The access log (api.md §1.9, TM-R13): time, method, **route template** (never the raw path or
//! query), status, latency, `node_name`, session id prefix (8 hex), error code and a request id.
//! Never bodies, `Authorization`, cookies, keys, tokens, challenges, signatures, HIBP prefixes, query
//! strings, ceremony ids or ciphertext.
//!
//! The middleware also sets `Pvault-Server` and `Pvault-Request-Id` on every response. Other
//! middleware and extractors add the node and session through [`set_node`] / [`set_session`].

use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::{MatchedPath, Request};
use axum::middleware::Next;
use axum::response::Response;
use http::HeaderValue;
use pvault_core::device::SessionId;

use crate::error::ErrorCode;
use crate::state::AppState;

/// Response header with the request id.
pub const REQUEST_ID_HEADER: &str = "pvault-request-id";

/// Per-request log fields filled in while the request runs.
#[derive(Debug, Default, Clone)]
struct LogFields {
    node: Option<String>,
    session: Option<String>,
}

/// Request extension: the shared log slot.
#[derive(Debug, Clone, Default)]
pub struct LogCtx(Arc<Mutex<LogFields>>);

/// Request extension: the request id (16 hex).
#[derive(Debug, Clone)]
pub struct RequestId(pub String);

/// Records the caller's node name for the access log.
pub fn set_node<B>(req: &http::Request<B>, node_name: &str) {
    if let Some(ctx) = req.extensions().get::<LogCtx>() {
        ctx.0.lock().unwrap_or_else(|e| e.into_inner()).node = Some(node_name.to_owned());
    }
}

/// Records the session (first 8 hex of the session id) for the access log.
pub fn set_session(extensions: &http::Extensions, session_id: &SessionId) {
    if let Some(ctx) = extensions.get::<LogCtx>() {
        let b = session_id.as_bytes();
        ctx.0.lock().unwrap_or_else(|e| e.into_inner()).session =
            Some(format!("{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3]));
    }
}

fn hex8(b: [u8; 8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The access-log middleware (outermost on both routers; `listener` names the socket).
pub async fn middleware(mut req: Request, next: Next) -> Response {
    let start = Instant::now();
    let id = req
        .extensions()
        .get::<AppState>()
        .and_then(|s| crate::rng::random_array::<8>(s.rng.as_ref()).ok())
        .map(hex8)
        .unwrap_or_else(|| "0000000000000000".into());
    let ctx = LogCtx::default();
    req.extensions_mut().insert(ctx.clone());
    req.extensions_mut().insert(RequestId(id.clone()));
    let method = req.method().clone();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_owned())
        .unwrap_or_else(|| "(unmatched)".into());

    let mut resp = next.run(req).await;

    let latency_ms = start.elapsed().as_millis();
    let fields = ctx.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let code = resp
        .extensions()
        .get::<ErrorCode>()
        .map(|c| c.0)
        .unwrap_or("-");
    tracing::info!(
        target: "pvault::access",
        request_id = %id,
        method = %method,
        route = %route,
        status = resp.status().as_u16(),
        latency_ms = latency_ms as u64,
        node = fields.node.as_deref().unwrap_or("-"),
        session = fields.session.as_deref().unwrap_or("-"),
        code,
    );
    let h = resp.headers_mut();
    h.insert(
        crate::http::version::SERVER_HEADER,
        HeaderValue::from_static(crate::SERVER_VERSION),
    );
    if let Ok(v) = HeaderValue::from_str(&id) {
        h.insert(REQUEST_ID_HEADER, v);
    }
    resp
}
