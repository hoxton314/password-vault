//! Audit log read and client events (api.md §7.2, TM-R13; §8 rows 42–43).
//!
//! - `GET /v1/audit?before=<id>&limit=<1..=200>` (session, native only) → `{entries, next_before}`,
//!   the caller's account only, newest first. Read-only; there is no delete endpoint.
//! - `POST /v1/audit/client-events {events: [{kind, counts?}]}` (session, native or extension):
//!   coarse, item-free events the server can't observe. They are client-asserted (an `unlock` session
//!   with a copied device key can inject them, CR-5), so every row is stored with
//!   `detail.source = "device"` and the audit view labels them "reported by device". The extension
//!   may post the rotation-agent events only (§4.16). `reanchor` also becomes an account event so the
//!   other devices alert at their next sync (§5.2).

use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http::StatusCode;
use pvault_core::encoding::VaultId;
use rusqlite::OptionalExtension;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::auth::session::Authed;
use crate::db::audit::{self, AuditEntry, Outcome};
use crate::error::{ApiError, ApiResult};
use crate::http::encoding::{ApiJson, ApiQuery};
use crate::http::limits::BODY_DEFAULT;
use crate::http::role::{NativeOnly, NativeOrExtension, Role};
use crate::state::AppState;

/// Default page size.
pub const DEFAULT_LIMIT: u32 = 50;
/// Largest page.
pub const MAX_LIMIT: u32 = 200;
/// Most events per `client-events` request.
pub const MAX_EVENTS: usize = 32;
/// Largest count accepted in `counts` (keeps rows small and sane).
pub const MAX_COUNT: u64 = 1_000_000;

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/audit", get(list))
        .route("/v1/account/events", get(evidence_events_for_target))
        .route("/v1/account/events/{event_id}", get(evidence_event))
        .route(
            "/v1/audit/client-events",
            post(client_events)
                .layer(DefaultBodyLimit::max(BODY_DEFAULT))
                .layer(axum::middleware::from_fn(
                    crate::http::idempotency::optional::<BODY_DEFAULT>,
                )),
        )
}

/// Audit rows are kept 2 years (data-model §5.2).
pub const RETENTION_MS: i64 = 730 * 24 * 3_600_000;

/// `server_meta` key: the id of the broken link already alerted on (one alert per break).
pub const CHAIN_ALERTED: &str = "audit_chain_alerted";

/// What one maintenance pass found and did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Maintenance {
    /// The first row whose `prev_hash` doesn't match its predecessor, if any.
    pub broken_at: Option<i64>,
    /// Whether this pass queued the alert (first sight of that break).
    pub alerted: bool,
    /// Rows pruned.
    pub pruned: usize,
}

/// The daily audit pass (review finding 9), in one transaction: check the hash chain
/// ([`audit::verify_chain`]) and alert once per broken link (Pushover `AuditChainBroken`, high), then
/// prune rows older than [`RETENTION_MS`] **by id**: everything below the first row (in id order) that
/// is still inside the window, so the remaining rows stay one contiguous suffix of the chain even if
/// the clock ever went backwards, and the newest row is always kept. The check runs before the prune,
/// so a break in the rows about to go is still reported.
pub fn maintain(conn: &rusqlite::Connection, now: i64) -> ApiResult<Maintenance> {
    let broken_at = audit::verify_chain(conn)?;
    maintain_checked(conn, now, broken_at)
}

/// [`maintain`] after the chain was checked (`broken_at`) in earlier, separate reads ([`daily`]).
pub fn maintain_checked(
    conn: &rusqlite::Connection,
    now: i64,
    broken_at: Option<i64>,
) -> ApiResult<Maintenance> {
    maintain_checked_with(conn, now, broken_at, RETENTION_MS)
}

/// [`maintain_checked`] with the install policy's retention (`policy.audit.retention`, option 32;
/// Strict = 2 years = [`RETENTION_MS`]).
pub fn maintain_checked_with(
    conn: &rusqlite::Connection,
    now: i64,
    broken_at: Option<i64>,
    retention_ms: i64,
) -> ApiResult<Maintenance> {
    let mut alerted = false;
    if let Some(id) = broken_at {
        let seen = crate::db::meta::get(conn, CHAIN_ALERTED)?;
        let id_s = id.to_string();
        if seen.as_deref() != Some(id_s.as_bytes()) {
            tracing::error!(row = id, "audit log hash chain broken");
            crate::routes::misc::push::enqueue_alert_note(
                conn,
                now,
                crate::routes::misc::push::Alert::AuditChainBroken,
                None,
                None,
                Some(&format!("First broken row: {id}.")),
            )?;
            crate::db::meta::set(conn, CHAIN_ALERTED, id_s.as_bytes())?;
            alerted = true;
        }
    }
    let cutoff = now - retention_ms;
    let pruned = conn.execute(
        "DELETE FROM audit_log WHERE id < (
             SELECT COALESCE((SELECT MIN(id) FROM audit_log WHERE ts >= ?1),
                             (SELECT MAX(id) FROM audit_log)))",
        [cutoff],
    )?;
    Ok(Maintenance {
        broken_at,
        alerted,
        pruned,
    })
}

/// Rows per read of the daily chain check.
const CHECK_PAGE: u32 = 5_000;

/// The chain checked in pages of [`CHECK_PAGE`] rows, each its own short read, so the check of a
/// long log doesn't hold the single database connection for its whole length (audit run 1,
/// hardening: it used to run inside the write transaction). Rows appended meanwhile are checked too.
async fn check_chain_in_pages(state: &AppState) -> ApiResult<Option<i64>> {
    let mut from = None;
    loop {
        let page = state
            .db
            .read(move |c| audit::verify_chain_page(c, from, CHECK_PAGE))
            .await?;
        if page.broken_at.is_some() || page.done {
            return Ok(page.broken_at);
        }
        from = page.last;
    }
}

/// The job body of [`maintain`] (daily): the chain check in short reads, then the alert and the
/// prune in one write transaction.
pub async fn daily(state: AppState) {
    let now = state.now();
    let retention_ms = state.config.policy.audit_retention_s * 1000;
    let broken_at = match check_chain_in_pages(&state).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(code = e.code, "audit maintenance failed (chain check)");
            return;
        }
    };
    match state
        .db
        .write(move |c| {
            let m = maintain_checked_with(c, now, broken_at, retention_ms)?;
            crate::db::evidence::prune(c, now)?;
            Ok(m)
        })
        .await
    {
        Ok(m) => tracing::info!(
            pruned = m.pruned,
            chain_ok = m.broken_at.is_none(),
            "audit maintenance"
        ),
        Err(e) => tracing::warn!(code = e.code, "audit maintenance failed"),
    }
}

// --- GET /v1/account/events/{event_id} --------------------------------------------------------------

/// api.md §19.4: an evidence event of the caller's own account (same role rules as `GET /v1/audit`):
/// `{event_id, kind, target, at, device_id, purpose, nonce, assertion}`. Unknown, another account's
/// or pruned → `404 not_found`.
async fn evidence_event(
    a: Authed<NativeOnly>,
    State(state): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> ApiResult<Response> {
    let id = pvault_core::encoding::decode_b64url_array::<16>(&id).map_err(|_| {
        ApiError::bad_request().with_details(serde_json::json!({ "field": "event_id" }))
    })?;
    let account = a.account_id;
    let v = state
        .db
        .read(move |c| crate::db::evidence::get(c, &account, &id))
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(ApiJson(v).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ForTargetQuery {
    kind: String,
    target: String,
}

/// api.md §19.4 (D97 review F2): `GET /v1/account/events?kind=key_remove|keyless_downgrade&target=`
/// (a credential id, base64url) → `{event_ids: [...]}`, the caller's own account's events of that
/// kind for that key, newest first (at most 16). A device that finds a key gone from the server's
/// list looks up its removal evidence with it and verifies each event itself (row 70).
async fn evidence_events_for_target(
    a: Authed<NativeOnly>,
    State(state): State<AppState>,
    ApiQuery(q): ApiQuery<ForTargetQuery>,
) -> ApiResult<Response> {
    use crate::db::evidence::EvidenceKind;
    let kind = match q.kind.as_str() {
        "key_remove" => EvidenceKind::KeyRemove,
        "keyless_downgrade" => EvidenceKind::KeylessDowngrade,
        _ => {
            return Err(
                ApiError::bad_request().with_details(serde_json::json!({ "field": "kind" }))
            );
        }
    };
    let target = pvault_core::encoding::decode_b64url(&q.target)
        .ok()
        .filter(|t| (1..=1023).contains(&t.len()))
        .ok_or_else(|| {
            ApiError::bad_request().with_details(serde_json::json!({ "field": "target" }))
        })?;
    let account = a.account_id;
    let ids = state
        .db
        .read(move |c| crate::db::evidence::ids_for_target(c, &account, kind, &target))
        .await?;
    let ids: Vec<String> = ids
        .iter()
        .map(|i| pvault_core::encoding::encode_b64url(i))
        .collect();
    Ok(ApiJson(serde_json::json!({ "event_ids": ids })).into_response())
}

// --- GET /v1/audit ----------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    before: Option<i64>,
    limit: Option<u32>,
}

async fn list(
    a: Authed<NativeOnly>,
    State(state): State<AppState>,
    ApiQuery(q): ApiQuery<ListQuery>,
) -> ApiResult<Response> {
    let limit = q.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) || q.before.is_some_and(|b| b < 1) {
        return Err(
            ApiError::bad_request().with_message("Expected 1 <= limit <= 200, before >= 1.")
        );
    }
    let account = a.account_id;
    let rows = state
        .db
        .read(move |c| audit::list(c, &account, q.before, limit))
        .await?;
    let next_before = if rows.len() == limit as usize {
        rows.last().map(|r| r.id)
    } else {
        None
    };
    let entries: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let detail = match serde_json::from_str::<Value>(&r.detail) {
                Ok(v @ Value::Object(_)) => v,
                _ => Value::Object(Map::new()),
            };
            json!({
                "id": r.id,
                "ts": r.ts,
                "event": r.event,
                "outcome": r.outcome,
                "device_id": r.device_id.map(|d| d.to_b64url()),
                "node_name": r.node_name,
                "webauthn_origin": r.webauthn_origin,
                "detail": detail,
            })
        })
        .collect();
    Ok(crate::http::encoding::json_response(
        StatusCode::OK,
        &json!({ "entries": entries, "next_before": next_before }),
    ))
}

// --- POST /v1/audit/client-events ---------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientEventsReq {
    events: Vec<ClientEvent>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientEvent {
    kind: String,
    #[serde(default)]
    counts: Option<Map<String, Value>>,
}

/// The client event kinds of api.md §7.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientKind {
    /// Rotation agent session started (rotation-agent M9, D50).
    AgentSessionStarted,
    /// Rotation agent session ended `{fills, approvals, denials, tainted}`.
    AgentSessionEnded,
    /// Client-side export (no counts).
    ExportPerformed,
    /// Import finished `{count}`.
    ImportCompleted,
    /// Manual vault re-anchor `{vault_id, from_seq, to_seq}` (§5.2, crypto §5.6).
    Reanchor,
    /// Recovery-kit self test `{ok}`.
    KitSelfTest,
}

impl ClientKind {
    /// Parses a `kind`.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "agent_session_started" => Self::AgentSessionStarted,
            "agent_session_ended" => Self::AgentSessionEnded,
            "export_performed" => Self::ExportPerformed,
            "import_completed" => Self::ImportCompleted,
            "reanchor" => Self::Reanchor,
            "kit_self_test" => Self::KitSelfTest,
            _ => return None,
        })
    }

    /// The stored event name (= the kind).
    pub const fn name(self) -> &'static str {
        match self {
            Self::AgentSessionStarted => "agent_session_started",
            Self::AgentSessionEnded => "agent_session_ended",
            Self::ExportPerformed => "export_performed",
            Self::ImportCompleted => "import_completed",
            Self::Reanchor => "reanchor",
            Self::KitSelfTest => "kit_self_test",
        }
    }

    /// Whether `role` may post it (api.md §4.16: the extension posts rotation events only).
    pub const fn allowed_for(self, role: Role) -> bool {
        match role {
            Role::Native => true,
            Role::Extension => matches!(self, Self::AgentSessionStarted | Self::AgentSessionEnded),
            Role::Web => false,
        }
    }
}

enum Field {
    Count,
    Bool,
    Seq,
    Vault,
}

fn schema(kind: ClientKind) -> &'static [(&'static str, Field)] {
    match kind {
        ClientKind::AgentSessionStarted | ClientKind::ExportPerformed => &[],
        ClientKind::AgentSessionEnded => &[
            ("fills", Field::Count),
            ("approvals", Field::Count),
            ("denials", Field::Count),
            ("tainted", Field::Count),
        ],
        ClientKind::ImportCompleted => &[("count", Field::Count)],
        ClientKind::Reanchor => &[
            ("vault_id", Field::Vault),
            ("from_seq", Field::Seq),
            ("to_seq", Field::Seq),
        ],
        ClientKind::KitSelfTest => &[("ok", Field::Bool)],
    }
}

/// A validated event: kind, the detail to store, and the re-anchored vault (for the grant check).
struct Checked {
    kind: ClientKind,
    detail: Value,
    vault: Option<VaultId>,
}

/// Checks `counts` against the kind's fields: exactly those keys, each of the right type. Kinds
/// without fields take no `counts` (or an empty object).
fn check(ev: ClientEvent) -> ApiResult<Checked> {
    let kind = ClientKind::parse(&ev.kind)
        .ok_or_else(|| ApiError::bad_request().with_message("Unknown client event kind."))?;
    let fields = schema(kind);
    let counts = ev.counts.unwrap_or_default();
    let bad = || ApiError::bad_request().with_message("Client event fields don't match its kind.");
    if counts.len() != fields.len() {
        return Err(bad());
    }
    let mut detail = Map::new();
    detail.insert("source".into(), Value::from("device"));
    let mut vault = None;
    for (name, field) in fields {
        let v = counts.get(*name).ok_or_else(bad)?;
        let stored = match field {
            Field::Count => Value::from(v.as_u64().filter(|n| *n <= MAX_COUNT).ok_or_else(bad)?),
            Field::Seq => Value::from(
                v.as_u64()
                    .filter(|n| *n >= 1 && *n <= i64::MAX as u64)
                    .ok_or_else(bad)?,
            ),
            Field::Bool => Value::from(v.as_bool().ok_or_else(bad)?),
            Field::Vault => {
                let id = v
                    .as_str()
                    .and_then(|s| VaultId::from_b64url(s).ok())
                    .ok_or_else(bad)?;
                vault = Some(id);
                Value::from(id.to_b64url())
            }
        };
        detail.insert((*name).to_owned(), stored);
    }
    if kind == ClientKind::Reanchor {
        let from = detail.get("from_seq").and_then(Value::as_u64);
        let to = detail.get("to_seq").and_then(Value::as_u64);
        if from >= to {
            return Err(bad());
        }
    }
    Ok(Checked {
        kind,
        detail: Value::Object(detail),
        vault,
    })
}

async fn client_events(
    a: Authed<NativeOrExtension>,
    State(state): State<AppState>,
    ApiJson(req): ApiJson<ClientEventsReq>,
) -> ApiResult<Response> {
    if req.events.is_empty() || req.events.len() > MAX_EVENTS {
        return Err(ApiError::bad_request().with_message("Expected 1 to 32 events."));
    }
    let mut checked = Vec::with_capacity(req.events.len());
    for ev in req.events {
        let c = check(ev)?;
        if !c.kind.allowed_for(a.role) {
            return Err(ApiError::native_app_required(a.role.as_str()));
        }
        checked.push(c);
    }
    let ctx = a.0.clone();
    let now = state.now();
    state
        .db
        .write(move |c| {
            for ev in &checked {
                if let Some(v) = &ev.vault {
                    let granted: Option<i64> = c
                        .query_row(
                            "SELECT 1 FROM vault_grants g JOIN vaults v ON v.vault_id = g.vault_id
                             WHERE g.vault_id = ?1 AND g.account_id = ?2 AND v.deleted_at IS NULL",
                            rusqlite::params![&v.as_bytes()[..], &ctx.account_id.as_bytes()[..]],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if granted.is_none() {
                        return Err(ApiError::not_found());
                    }
                }
                let entry = AuditEntry::new(ev.kind.name(), Outcome::Ok)
                    .account(ctx.account_id)
                    .device(ctx.device_id)
                    .session(ctx.session_id)
                    .node(&ctx.node)
                    .detail(ev.detail.clone());
                audit::record(c, now, &entry)?;
                if ev.kind == ClientKind::Reanchor {
                    let mut d = ev.detail.clone();
                    if let Value::Object(m) = &mut d {
                        m.insert("device_id".into(), Value::from(ctx.device_id.to_b64url()));
                    }
                    crate::db::events::record(c, &ctx.account_id, now, "reanchor", &d)?;
                }
            }
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: &str, counts: Value) -> ClientEvent {
        ClientEvent {
            kind: kind.into(),
            counts: match counts {
                Value::Null => None,
                Value::Object(m) => Some(m),
                _ => panic!(),
            },
        }
    }

    #[test]
    fn schemas() {
        assert!(check(ev("export_performed", Value::Null)).is_ok());
        assert!(check(ev("export_performed", json!({}))).is_ok());
        assert!(check(ev("export_performed", json!({"x": 1}))).is_err());
        assert!(check(ev("import_completed", json!({"count": 3}))).is_ok());
        assert!(check(ev("import_completed", json!({"count": -1}))).is_err());
        assert!(check(ev("import_completed", json!({"count": "3"}))).is_err());
        assert!(check(ev("import_completed", Value::Null)).is_err());
        assert!(check(ev("kit_self_test", json!({"ok": true}))).is_ok());
        assert!(check(ev("kit_self_test", json!({"ok": 1}))).is_err());
        let ended = json!({"fills": 1, "approvals": 2, "denials": 0, "tainted": 0});
        assert!(check(ev("agent_session_ended", ended)).is_ok());
        assert!(check(ev("agent_session_ended", json!({"fills": 1}))).is_err());
        let v = "AAAAAAAAAAAAAAAAAAAAAA";
        assert!(
            check(ev(
                "reanchor",
                json!({"vault_id": v, "from_seq": 3, "to_seq": 9})
            ))
            .is_ok()
        );
        assert!(
            check(ev(
                "reanchor",
                json!({"vault_id": v, "from_seq": 9, "to_seq": 3})
            ))
            .is_err()
        );
        assert!(
            check(ev(
                "reanchor",
                json!({"vault_id": "x", "from_seq": 1, "to_seq": 2})
            ))
            .is_err()
        );
        assert!(check(ev("login", Value::Null)).is_err());
    }

    #[test]
    fn roles() {
        assert!(ClientKind::Reanchor.allowed_for(Role::Native));
        assert!(!ClientKind::Reanchor.allowed_for(Role::Extension));
        assert!(ClientKind::AgentSessionEnded.allowed_for(Role::Extension));
        assert!(!ClientKind::AgentSessionEnded.allowed_for(Role::Web));
    }
}
