//! HIBP range proxy (api.md §7.1, D21, TM-R28; §8 row 41).
//!
//! `POST /v1/hibp/ranges {prefixes}` (session; native or extension) → `{ranges: {prefix: body}}`.
//! 1–64 prefixes, each exactly 5 upper-case hex characters. Decoys and padding are the **client's**
//! job (core, CR-9); the server can't tell a decoy from a real prefix and treats every one alike.
//!
//! Per prefix: the `hibp_cache` row if younger than 7 days, else `GET <outbound.hibp_range_base><P>`
//! with `Add-Padding: true` and a generic `User-Agent`, 5 s timeout; the body is returned unchanged.
//! Any upstream failure → `502 upstream_unavailable` for the whole batch (successful fetches are still
//! cached). The cache row holds only `prefix, body, fetched_at`: who asked is never stored, and the
//! prefixes never reach the access log, the audit log or an error.
//!
//! SPEC-DEVIATION: data-model §5.2 `hibp_cache.body`: stored uncompressed, not zstd (no compression
//! crate in the tree; rows are ~35 KB and pruned after 7 days).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::routing::post;
use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::Full;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::Semaphore;

use super::outbound::{self, HttpClient};
use crate::auth::session::Authed;
use crate::error::{ApiError, ApiResult};
use crate::http::encoding::ApiJson;
use crate::http::ratelimit::ThrottleKind;
use crate::http::role::NativeOrExtension;
use crate::state::AppState;

/// Most prefixes per request.
pub const MAX_PREFIXES: usize = 64;
/// Cache lifetime (api.md §7.1: 7 days).
pub const CACHE_TTL_MS: i64 = 7 * 24 * 3_600_000;
/// Upstream timeout per prefix.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest upstream body accepted (a padded range is ~30–40 KB).
const MAX_UPSTREAM_BODY: usize = 1 << 20;
/// Upstream requests in flight per batch.
const UPSTREAM_CONCURRENCY: usize = 8;
/// The generic `User-Agent` (HIBP requires one; it names nothing about the owner or the vault).
pub const USER_AGENT: &str = "hibp-range-client";

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/hibp/ranges", post(ranges))
        // install-policy §3.10 option 35: off = no outbound HIBP calls, `403 feature_disabled`.
        .route_layer(axum::middleware::from_fn(crate::policy::require_hibp))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RangesReq {
    prefixes: Vec<String>,
}

/// `true` for exactly 5 characters of `0-9A-F`.
pub fn valid_prefix(p: &str) -> bool {
    p.len() == 5
        && p.bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

async fn ranges(
    a: Authed<NativeOrExtension>,
    State(state): State<AppState>,
    ApiJson(req): ApiJson<RangesReq>,
) -> ApiResult<axum::response::Response> {
    state
        .throttle
        .check(ThrottleKind::Hibp, &a.session_id.to_b64url(), state.now())?;
    if req.prefixes.is_empty() || req.prefixes.len() > MAX_PREFIXES {
        return Err(ApiError::bad_request().with_message("Expected 1 to 64 prefixes."));
    }
    if !req.prefixes.iter().all(|p| valid_prefix(p)) {
        return Err(ApiError::bad_request()
            .with_message("Each prefix must be 5 upper-case hex characters."));
    }
    let wanted: BTreeSet<String> = req.prefixes.into_iter().collect();
    let body = lookup(&state, wanted).await?;
    Ok(crate::http::encoding::json_response(
        StatusCode::OK,
        &json!({ "ranges": body }),
    ))
}

/// Serves `wanted` from the cache and upstream.
async fn lookup(state: &AppState, wanted: BTreeSet<String>) -> ApiResult<BTreeMap<String, String>> {
    let now = state.now();
    let fresh_after = now - CACHE_TTL_MS;
    let keys: Vec<String> = wanted.iter().cloned().collect();
    let mut out: BTreeMap<String, String> = state
        .db
        .read(move |c| {
            let mut st = c.prepare_cached(
                "SELECT body FROM hibp_cache WHERE prefix = ?1 AND fetched_at > ?2",
            )?;
            let mut found = BTreeMap::new();
            for p in keys {
                let body: Option<Vec<u8>> = st
                    .query_row(params![p, fresh_after], |r| r.get(0))
                    .optional()?;
                // A cached body that isn't UTF-8 can't have been stored by us; refetch it.
                if let Some(s) = body.and_then(|b| String::from_utf8(b).ok()) {
                    found.insert(p, s);
                }
            }
            Ok(found)
        })
        .await?;

    let missing: Vec<String> = wanted
        .into_iter()
        .filter(|p| !out.contains_key(p))
        .collect();
    if missing.is_empty() {
        return Ok(out);
    }

    let client = Arc::new(outbound::client());
    let permits = Arc::new(Semaphore::new(UPSTREAM_CONCURRENCY));
    let base = state.config.outbound.hibp_range_base.clone();
    let mut set = tokio::task::JoinSet::new();
    for p in missing {
        let (client, permits, base) = (client.clone(), permits.clone(), base.clone());
        set.spawn(async move {
            let _permit = permits.acquire_owned().await;
            let r = fetch_range(&client, &base, &p).await;
            (p, r)
        });
    }
    let mut fetched = Vec::new();
    let mut failed = false;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((p, Ok(body))) => fetched.push((p, body)),
            Ok((_, Err(kind))) => {
                // Never the prefix or the URL (api.md §1.9).
                tracing::warn!(kind, "HIBP upstream request failed");
                failed = true;
            }
            Err(_) => failed = true,
        }
    }
    if !fetched.is_empty() {
        let rows = fetched.clone();
        state
            .db
            .write(move |c| {
                let mut st = c.prepare_cached(
                    "INSERT INTO hibp_cache (prefix, body, fetched_at) VALUES (?1, ?2, ?3)
                     ON CONFLICT (prefix) DO UPDATE SET body = excluded.body,
                         fetched_at = excluded.fetched_at",
                )?;
                for (p, body) in rows {
                    st.execute(params![p, body.as_bytes(), now])?;
                }
                trim_cache(c, MAX_CACHE_ROWS)
            })
            .await?;
    }
    if failed {
        return Err(ApiError::upstream_unavailable());
    }
    out.extend(fetched);
    Ok(out)
}

async fn fetch_range(
    client: &HttpClient,
    base: &str,
    prefix: &str,
) -> Result<String, &'static str> {
    let uri: http::Uri = format!("{base}{prefix}")
        .parse()
        .map_err(|_| "bad_base_url")?;
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header("Add-Padding", "true")
        .header(header::USER_AGENT, USER_AGENT)
        .body(Full::new(Bytes::new()))
        .map_err(|_| "bad_request")?;
    let (status, body) = outbound::fetch(client, req, UPSTREAM_TIMEOUT, MAX_UPSTREAM_BODY)
        .await
        .map_err(|e| e.as_str())?;
    if status != StatusCode::OK {
        return Err("status");
    }
    // Returned unchanged inside a JSON string, so it must be text.
    String::from_utf8(body.to_vec()).map_err(|_| "not_utf8")
}

/// Most `hibp_cache` rows kept (audit run 1, hardening): about 140 MB at ~35 KB a range. Without a
/// cap the table could grow to all 2^20 prefixes (~36 GB), copied by every nightly snapshot.
pub const MAX_CACHE_ROWS: i64 = 4096;

/// Deletes all but the `max` most recently fetched cache rows.
pub fn trim_cache(c: &rusqlite::Connection, max: i64) -> ApiResult<()> {
    c.execute(
        "DELETE FROM hibp_cache WHERE prefix IN (
             SELECT prefix FROM hibp_cache ORDER BY fetched_at DESC, prefix LIMIT -1 OFFSET ?1)",
        [max],
    )?;
    Ok(())
}

/// Drops cache rows older than the TTL (they would be refetched anyway); keeps the table bounded.
pub(super) async fn prune_cache(state: AppState) {
    let cutoff = state.now() - CACHE_TTL_MS;
    let r = state
        .db
        .write(move |c| {
            c.execute("DELETE FROM hibp_cache WHERE fetched_at <= ?1", [cutoff])?;
            Ok(())
        })
        .await;
    if let Err(e) = r {
        tracing::warn!(code = e.code, "HIBP cache pruning failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes() {
        assert!(valid_prefix("21BD1"));
        assert!(valid_prefix("00000"));
        assert!(!valid_prefix("21bd1"));
        assert!(!valid_prefix("21BD"));
        assert!(!valid_prefix("21BD1F"));
        assert!(!valid_prefix("21BG1"));
        assert!(!valid_prefix("21BD\u{0661}"));
    }
}
