//! CSRF (api.md §1.5): every non-GET request on `server.sock`, whatever its auth kind, must carry
//! `Pvault-Csrf: 1`; missing → 403 `csrf`. With `SameSite=Strict` cookies and no CORS headers ever, a
//! cross-site page can't make a browser send it.

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::Method;

use crate::error::ApiError;

/// The header.
pub const CSRF_HEADER: &str = "pvault-csrf";

/// Middleware.
pub async fn middleware(req: Request, next: Next) -> Response {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        let mut v = req.headers().get_all(CSRF_HEADER).iter();
        let ok = matches!((v.next(), v.next()), (Some(h), None) if h == "1");
        if !ok {
            return ApiError::csrf().into_response();
        }
    }
    next.run(req).await
}
