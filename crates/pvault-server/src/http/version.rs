//! Versioning (api.md §1.4): path prefix `/v1/`; every client sends `Pvault-Client: <platform>/<semver>`;
//! a client below `min_client` for its platform gets **426 `client_too_old`** on every `/v1/` endpoint
//! except `/v1/meta` (which is how it learns the minimum). A missing or malformed header on a `/v1/`
//! endpoint → 400 `bad_request`. Static files and the health socket aren't versioned. The server sends
//! `Pvault-Server: <semver>` on every response ([`crate::http::log`]).

use axum::extract::{FromRequestParts, Request};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::request::Parts;
use serde_json::json;

use crate::error::ApiError;
use crate::http::role::Platform;
use crate::state::AppState;

/// The request header.
pub const CLIENT_HEADER: &str = "pvault-client";
/// The response header.
pub const SERVER_HEADER: &str = "pvault-server";

/// `major.minor.patch`, decimal, no leading zeros, no pre-release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Semver {
    /// Major.
    pub major: u32,
    /// Minor.
    pub minor: u32,
    /// Patch.
    pub patch: u32,
}

impl Semver {
    /// Parses `x.y.z`.
    pub fn parse(s: &str) -> Option<Self> {
        let mut it = s.split('.');
        let mut n = || -> Option<u32> {
            let p = it.next()?;
            if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            if p.len() > 1 && p.starts_with('0') {
                return None;
            }
            p.parse().ok()
        };
        let v = Self {
            major: n()?,
            minor: n()?,
            patch: n()?,
        };
        if it.next().is_some() {
            return None;
        }
        Some(v)
    }
}

impl std::fmt::Display for Semver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// The parsed `Pvault-Client` header (request extension on `/v1/` routes other than `/v1/meta`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientInfo {
    /// Declared platform.
    pub platform: Platform,
    /// Declared version.
    pub version: Semver,
}

impl ClientInfo {
    /// Parses `<platform>/<semver>`.
    pub fn parse(s: &str) -> Option<Self> {
        let (p, v) = s.split_once('/')?;
        Some(Self {
            platform: Platform::parse(p)?,
            version: Semver::parse(v)?,
        })
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ClientInfo {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<ClientInfo>()
            .copied()
            .ok_or_else(|| {
                ApiError::bad_request().with_details(json!({ "header": "Pvault-Client" }))
            })
    }
}

fn versioned(path: &str) -> bool {
    path.starts_with("/v1/") && path != "/v1/meta"
}

/// `GET /v1/ws` (api.md §18.5): a browser can't set `Pvault-Client` on a WebSocket handshake (the
/// same reason `Origin` replaces `Pvault-Csrf` there), so a missing header is accepted on this path
/// only; a header that is sent is still parsed and held to `min_client`.
const WS_PATH: &str = "/v1/ws";

/// Middleware.
pub async fn middleware(mut req: Request, next: Next) -> Response {
    let path = req.uri().path();
    if !versioned(path) {
        // /v1/meta: record the header if it parses, never refuse.
        if let Some(info) = single_header(&req).and_then(ClientInfo::parse) {
            req.extensions_mut().insert(info);
        }
        return next.run(req).await;
    }
    if path == WS_PATH && req.headers().get(CLIENT_HEADER).is_none() {
        return next.run(req).await;
    }
    let Some(info) = single_header(&req).and_then(ClientInfo::parse) else {
        return ApiError::bad_request()
            .with_message("Missing or malformed Pvault-Client header.")
            .with_details(json!({ "header": "Pvault-Client" }))
            .into_response();
    };
    if let Some(state) = req.extensions().get::<AppState>()
        && let Some(min) = state.config.min_client_versions().get(&info.platform)
        && info.version < *min
    {
        return ApiError::client_too_old()
            .with_details(json!({ "min_client": min.to_string() }))
            .into_response();
    }
    req.extensions_mut().insert(info);
    next.run(req).await
}

fn single_header(req: &Request) -> Option<&str> {
    let mut v = req.headers().get_all(CLIENT_HEADER).iter();
    match (v.next(), v.next()) {
        (Some(h), None) => h.to_str().ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver() {
        assert_eq!(
            Semver::parse("1.2.3"),
            Some(Semver {
                major: 1,
                minor: 2,
                patch: 3
            })
        );
        assert!(Semver::parse("0.0.0").is_some());
        for bad in [
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.2.x",
            "1.2.3-beta",
            "",
            "1..3",
            "+1.2.3",
        ] {
            assert!(Semver::parse(bad).is_none(), "{bad}");
        }
        assert!(Semver::parse("1.10.0") > Semver::parse("1.9.9"));
        assert_eq!(
            ClientInfo::parse("linux/0.3.1").map(|c| c.platform),
            Some(Platform::Linux)
        );
        assert!(ClientInfo::parse("Linux/0.3.1").is_none());
        assert!(ClientInfo::parse("linux").is_none());
    }
}
