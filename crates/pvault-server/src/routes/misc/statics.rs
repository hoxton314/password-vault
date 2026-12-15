//! The static web app (api.md §1.10, TM-R6, TM-R7, TM-R12) and `apple-app-site-association`
//! (§4.5a, D29, TM-R49). All behind gate 2 like every route; no session, no cookies read.
//!
//! Files come from `outbound.static_dir` (baked into the image, read-only rootfs):
//!
//! | Path | File |
//! |---|---|
//! | `GET /` | `index.html` |
//! | `GET /ceremony` | `ceremony.html` |
//! | `GET /assets/<path>` | `assets/<path>` (hashed names: `Cache-Control: immutable`) |
//! | `GET /bundle-manifest.json` | `bundle-manifest.json`, as-is (owner-signed, TM-R7) |
//!
//! Every static response carries [`CSP`], `Cross-Origin-Opener-Policy: same-origin`,
//! `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`; `Cache-Control` is `no-store`
//! except for `/assets/*` (non-HTML), which is `public, max-age=31536000, immutable`. The bundle
//! manifest covers these header values byte for byte, so they are constants here.
//!
//! Paths are validated component by component (no `.`/`..`, no hidden names, no backslashes or NUL),
//! then canonicalised and required to stay under the static dir; only regular files ≤ 32 MiB are
//! served.
//!
//! `GET /.well-known/apple-app-site-association` (any query string, including `?mode=developer`) →
//! exactly `{"webcredentials":{"apps":["<team_id>.<bundle_id>"]}}` from the `[apple]` config,
//! `Content-Type: application/json`, no redirect; 404 when `[apple]` is absent.
//!
//! SPEC-DEVIATION: api.md §4.5a / TM-R49: the app id comes from the root-owned, read-only server
//! config rather than a file baked into the image (as the Phase 2 orchestration asked); the server uid
//! still can't change it, and the config refuses wildcards.

use std::path::{Component, Path, PathBuf};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use axum::routing::get;
use http::{HeaderValue, StatusCode, header};

use crate::error::{ApiError, ApiResult};
use crate::http::encoding::ApiPath;
use crate::state::AppState;

/// The web viewer's Content-Security-Policy (TM-R6): nothing but same-origin scripts (plus WASM),
/// styles, images and fonts; same-origin `fetch` only; no framing, no `<base>`, forms to self, Trusted
/// Types for script sinks.
pub const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; \
style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; manifest-src 'self'; \
frame-ancestors 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'";
/// `Cache-Control` for HTML and everything outside `/assets/`.
pub const NO_STORE: &str = "no-store";
/// `Cache-Control` for hashed assets.
pub const IMMUTABLE: &str = "public, max-age=31536000, immutable";
/// Largest file served.
pub const MAX_FILE: u64 = 32 << 20;
/// Deepest asset path.
const MAX_DEPTH: usize = 8;

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(index))
        .route("/ceremony", get(ceremony))
        .route("/assets/{*path}", get(asset))
        .route("/bundle-manifest.json", get(bundle_manifest))
        .route("/.well-known/apple-app-site-association", get(aasa))
}

async fn index(State(state): State<AppState>) -> ApiResult<Response> {
    serve(&state, "index.html".into(), NO_STORE).await
}

async fn ceremony(State(state): State<AppState>) -> ApiResult<Response> {
    serve(&state, "ceremony.html".into(), NO_STORE).await
}

async fn bundle_manifest(State(state): State<AppState>) -> ApiResult<Response> {
    serve(&state, "bundle-manifest.json".into(), NO_STORE).await
}

async fn asset(
    State(state): State<AppState>,
    ApiPath(path): ApiPath<String>,
) -> ApiResult<Response> {
    let rel = safe_relative(&path).ok_or_else(ApiError::not_found)?;
    let cache = if extension(&rel) == Some("html") {
        NO_STORE
    } else {
        IMMUTABLE
    };
    serve(&state, Path::new("assets").join(rel), cache).await
}

async fn aasa(State(state): State<AppState>) -> ApiResult<Response> {
    let apple = state
        .config
        .apple
        .as_ref()
        .ok_or_else(ApiError::not_found)?;
    let body = aasa_json(&apple.app_id());
    let mut r = Response::new(Body::from(body));
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(NO_STORE));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(r)
}

/// The association file for `app_id` (TM-R49: only the pvault App ID, `webcredentials` only).
pub fn aasa_json(app_id: &str) -> String {
    serde_json::json!({ "webcredentials": { "apps": [app_id] } }).to_string()
}

/// A request path made safe: `None` unless every `/`-separated component is a plain, visible name.
pub fn safe_relative(p: &str) -> Option<PathBuf> {
    if p.is_empty() || p.len() > 1024 || p.contains(['\\', '\0']) {
        return None;
    }
    let mut out = PathBuf::new();
    let mut depth = 0;
    for c in p.split('/') {
        if c.is_empty() || c.starts_with('.') || c.len() > 255 {
            return None;
        }
        depth += 1;
        if depth > MAX_DEPTH {
            return None;
        }
        out.push(c);
    }
    // Belt and braces: the components must all be normal.
    out.components()
        .all(|c| matches!(c, Component::Normal(_)))
        .then_some(out)
}

fn extension(p: &Path) -> Option<&str> {
    p.extension().and_then(|e| e.to_str())
}

/// Content type by extension.
pub fn content_type(p: &Path) -> &'static str {
    match extension(p).map(str::to_ascii_lowercase).as_deref() {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("json" | "map") => "application/json",
        Some("webmanifest") => "application/manifest+json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/vnd.microsoft.icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        // The self-hosted fonts of `crates/pvault-ui/fonts` (the web viewer's, Phase 5) are TTF.
        Some("ttf") => "font/ttf",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Reads `root/rel` if it is a regular file under `root` (after resolving symlinks) of at most
/// [`MAX_FILE`] bytes; `None` otherwise.
fn read_under(root: &Path, rel: &Path) -> Option<Vec<u8>> {
    let root = root.canonicalize().ok()?;
    let full = root.join(rel).canonicalize().ok()?;
    if !full.starts_with(&root) {
        return None;
    }
    let meta = std::fs::metadata(&full).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return None;
    }
    let bytes = std::fs::read(&full).ok()?;
    (bytes.len() as u64 <= MAX_FILE).then_some(bytes)
}

async fn serve(state: &AppState, rel: PathBuf, cache: &'static str) -> ApiResult<Response> {
    let root = state.config.outbound.static_dir.clone();
    let rel2 = rel.clone();
    let bytes = tokio::task::spawn_blocking(move || read_under(&root, &rel2))
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(ApiError::not_found)?;
    let mut r = Response::new(Body::from(bytes));
    *r.status_mut() = StatusCode::OK;
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type(&rel)),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    security_headers(h);
    Ok(r)
}

/// The security headers of every static response (api.md §1.10).
pub fn security_headers(h: &mut http::HeaderMap) {
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(safe_relative("app.js"), Some(PathBuf::from("app.js")));
        assert_eq!(safe_relative("a/b.css"), Some(PathBuf::from("a/b.css")));
        for bad in [
            "", "../x", "a/../b", "./a", ".hidden", "a//b", "a/", "/a", "a\\b", "a\0", "a/.git/x",
        ] {
            assert_eq!(safe_relative(bad), None, "{bad:?}");
        }
        assert!(safe_relative("a/".repeat(8).trim_end_matches('/')).is_some());
        assert_eq!(safe_relative("a/".repeat(9).trim_end_matches('/')), None);
    }

    #[test]
    fn content_types() {
        for (name, ty) in [
            ("a.html", "text/html; charset=utf-8"),
            ("a.wasm", "application/wasm"),
            ("fonts/Inter.woff2", "font/woff2"),
            ("fonts/Inter.woff", "font/woff"),
            ("fonts/IBMPlexMono-Regular.ttf", "font/ttf"),
            ("fonts/UPPER.TTF", "font/ttf"),
            ("a.otf", "application/octet-stream"),
            ("noext", "application/octet-stream"),
        ] {
            assert_eq!(content_type(Path::new(name)), ty, "{name}");
        }
    }

    #[test]
    fn aasa_shape() {
        assert_eq!(
            aasa_json("ABCDE12345.dev.example.pvault"),
            r#"{"webcredentials":{"apps":["ABCDE12345.dev.example.pvault"]}}"#
        );
    }
}
