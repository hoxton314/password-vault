//! Google's Android attestation status list (crypto §26.11 check 2; D85 GAP-ATT-7): fetched daily
//! per its `Cache-Control` (at least hourly apart), cached in `android_status_cache`. The last list
//! stays in use; after 7 days stale a warning is pushed weekly; after 30 days new Android approver
//! enrolments and attestations are refused (`status_list_stale`), existing approvers keep working.

use std::collections::BTreeSet;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::Full;
use rusqlite::{Connection, OptionalExtension, params};

use crate::error::ApiResult;
use crate::routes::misc::push::{Alert, enqueue_alert};
use crate::state::AppState;

/// The list's URL.
pub const URL: &str = "https://android.googleapis.com/attestation/status";
const DAY_MS: i64 = 86_400_000;
const MAX_BODY: usize = 16 << 20;

/// The cached list.
#[derive(Debug, Default)]
pub struct StatusList {
    revoked: BTreeSet<String>,
    fetched_at: Option<i64>,
}

impl StatusList {
    /// Whether a certificate serial (lower-case hex, leading zeros stripped) is REVOKED / SUSPENDED.
    pub fn revoked(&self, serial: &str) -> bool {
        self.revoked.contains(serial.trim_start_matches('0'))
    }

    /// More than 30 days old, or never fetched (D85).
    pub fn too_stale(&self, now: i64) -> bool {
        self.fetched_at.is_none_or(|t| now - t > 30 * DAY_MS)
    }
}

/// Parses the JSON (`{"entries": {"<serial hex>": {"status": "REVOKED" | "SUSPENDED", …}}}`).
pub fn parse(body: &[u8]) -> Option<BTreeSet<String>> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let e = v.get("entries")?.as_object()?;
    Some(
        e.iter()
            .filter(|(_, s)| {
                matches!(
                    s.get("status").and_then(|x| x.as_str()),
                    Some("REVOKED" | "SUSPENDED")
                )
            })
            .map(|(k, _)| k.to_ascii_lowercase().trim_start_matches('0').to_owned())
            .collect(),
    )
}

/// The cached list (empty and "never fetched" without a row).
pub fn load(c: &Connection, _now: i64) -> ApiResult<StatusList> {
    let row: Option<(Vec<u8>, i64)> = c
        .query_row(
            "SELECT body, fetched_at FROM android_status_cache WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(match row {
        Some((b, t)) => StatusList {
            revoked: parse(&b).unwrap_or_default(),
            fetched_at: Some(t),
        },
        None => StatusList::default(),
    })
}

/// The refresh interval the list asks for (`Cache-Control: max-age`), kept between 1 h and 24 h:
/// the list is fetched daily at least (crypto §26.11 check 2, D85), whatever the header says (IP-9
/// review L4: an unbounded `max-age` would stop refreshes and so hide new revocations).
pub const MAX_AGE_MIN_S: i64 = 3600;
/// See [`MAX_AGE_MIN_S`].
pub const MAX_AGE_MAX_S: i64 = 86_400;

/// `max-age` of a `Cache-Control` header, clamped to [`MAX_AGE_MIN_S`]..=[`MAX_AGE_MAX_S`] (24 h
/// without one).
pub fn max_age_s(h: &http::HeaderMap) -> i64 {
    h.get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.split(',')
                .find_map(|p| p.trim().strip_prefix("max-age=")?.parse::<i64>().ok())
        })
        .unwrap_or(MAX_AGE_MAX_S)
        .clamp(MAX_AGE_MIN_S, MAX_AGE_MAX_S)
}

/// The hourly tick: fetches when the cached copy is older than its `max-age`, warns when stale.
pub async fn job(state: AppState) {
    let now = state.now();
    let due = state
        .db
        .read(move |c| {
            Ok(c.query_row(
                "SELECT fetched_at, max_age_s FROM android_status_cache WHERE id = 1",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()?)
        })
        .await
        .ok()
        .flatten()
        // A row stored by an older build may hold a larger `max_age_s`: the cap applies to it too.
        .is_none_or(|(t, age)| now - t >= age.clamp(MAX_AGE_MIN_S, MAX_AGE_MAX_S) * 1000);
    if due {
        let client = crate::routes::misc::outbound::client();
        if let Ok(req) = Request::get(URL)
            .header(header::USER_AGENT, "pvault-server")
            .body(Full::new(Bytes::new()))
        {
            match tokio::time::timeout(Duration::from_secs(30), client.request(req)).await {
                Ok(Ok(resp)) if resp.status() == StatusCode::OK => {
                    let age = max_age_s(resp.headers());
                    use http_body_util::BodyExt;
                    if let Ok(Ok(b)) = tokio::time::timeout(
                        Duration::from_secs(30),
                        http_body_util::Limited::new(resp.into_body(), MAX_BODY).collect(),
                    )
                    .await
                    {
                        let body = b.to_bytes().to_vec();
                        if parse(&body).is_some() {
                            let _ = state
                                .db
                                .write(move |c| {
                                    c.execute(
                                        "INSERT INTO android_status_cache (id, body, fetched_at, max_age_s) VALUES (1, ?1, ?2, ?3)
                                         ON CONFLICT (id) DO UPDATE SET body = excluded.body, fetched_at = excluded.fetched_at,
                                             max_age_s = excluded.max_age_s",
                                        params![body, now, age],
                                    )?;
                                    Ok(())
                                })
                                .await;
                        }
                    }
                }
                _ => tracing::info!("Android attestation status list not fetched"),
            }
        }
    }
    // The weekly stale warning (only once a list was ever fetched: a server without Android devices
    // that never reached Google isn't warned forever).
    let _ = state
        .db
        .write(move |c| {
            let row: Option<(i64, Option<i64>)> = c
                .query_row(
                    "SELECT fetched_at, warned_at FROM android_status_cache WHERE id = 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((t, warned)) = row
                && now - t > 7 * DAY_MS
                && warned.is_none_or(|w| now - w >= 7 * DAY_MS)
            {
                enqueue_alert(c, now, Alert::AndroidStatusStale, None, None)?;
                c.execute(
                    "UPDATE android_status_cache SET warned_at = ?1 WHERE id = 1",
                    [now],
                )?;
            }
            Ok(())
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cc(v: &str) -> http::HeaderMap {
        let mut h = http::HeaderMap::new();
        h.insert(
            header::CACHE_CONTROL,
            http::HeaderValue::from_str(v).unwrap(),
        );
        h
    }

    /// IP-9 review L4: `max-age` is kept between 1 h and 24 h.
    #[test]
    fn max_age_is_capped() {
        assert_eq!(max_age_s(&http::HeaderMap::new()), 86_400);
        assert_eq!(max_age_s(&cc("public, max-age=7200")), 7200);
        assert_eq!(max_age_s(&cc("max-age=60")), 3600);
        assert_eq!(max_age_s(&cc("max-age=31536000")), 86_400);
        assert_eq!(max_age_s(&cc("max-age=-5")), 3600);
        assert_eq!(max_age_s(&cc("no-store")), 86_400);
    }
}
