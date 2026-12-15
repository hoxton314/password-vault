//! The paste routes (api.md §18.4).

use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, StatusCode};
use pvault_core::attachment::plaintext_len;
use pvault_core::encoding::{DeviceId, encode_b64url};
use pvault_core::paste::PasteId;
use rusqlite::params;
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};

use super::store::{self, PasteRow, PasteState};
use super::{audit_ok, bad, remove_files, require_paste_session, too_large};
use crate::auth::session::{Authed, SessionCtx};
use crate::db::devices;
use crate::error::{ApiError, ApiResult};
use crate::http::encoding::{ApiJson, ApiPath, B64, B64Bytes, body_bytes, json_response};
use crate::http::limits::{ATTACHMENT_PART_SIZE, PASTE_RECORD_MAX, PASTE_RECORD_MIN};
use crate::http::ratelimit::ThrottleKind;
use crate::routes::misc::attachments::{
    Busy, Verify, blocking, content_length, header_ok, is_octet_stream, serve_blob,
    verify_and_promote, write_part,
};
use crate::state::AppState;

const MIN_MS: i64 = 60_000;
const DAY_MS: i64 = 24 * 60 * MIN_MS;
/// `client_created_at` must be within this of server time (api.md §18.4: ±24 h).
pub const CLIENT_SKEW_MS: i64 = DAY_MS;
/// Shortest finite lifetime (api.md §18.4: 60 s).
pub const MIN_LIFETIME_MS: i64 = MIN_MS;
/// Longest finite lifetime under Strict (api.md §18.4: 366 days; `policy.paste.max_lifetime`).
#[cfg_attr(not(test), allow(dead_code))] // the server reads `policy.paste.max_lifetime`
pub const MAX_LIFETIME_MS: i64 = 366 * DAY_MS;
/// A taken one-time file stays downloadable by the taking session this long (api.md §18.4).
pub const TAKEN_BLOB_MS: i64 = 10 * MIN_MS;

#[derive(Deserialize)]
pub(crate) struct IdPath {
    id: PasteId,
}

#[derive(Deserialize)]
pub(crate) struct PartPath {
    id: PasteId,
    n: u64,
}

fn throttle_key(ctx: &SessionCtx) -> String {
    ctx.session_id.to_b64url()
}

fn busy_error() -> ApiError {
    ApiError::conflict(
        "upload_conflict",
        "Another request on this paste is running.",
    )
    .with_details(json!({ "state": null, "received": null }))
}

fn conflict(row: &PasteRow) -> ApiError {
    ApiError::conflict("upload_conflict", "Upload is not in the expected state.")
        .with_details(json!({ "state": row.state.as_str(), "received": row.received }))
}

/// [`check_expiry_max`] under Strict (366 days).
#[cfg(test)]
fn check_expiry(expires_at: Option<u64>, now: i64) -> ApiResult<Option<i64>> {
    check_expiry_max(expires_at, now, Some(MAX_LIFETIME_MS))
}

/// `expires_at` within the create bounds (api.md §18.4): `None` = never. `max_ms` is the install
/// policy's longest finite lifetime (`policy.paste.max_lifetime`, option 30; Strict = 366 days =
/// [`MAX_LIFETIME_MS`]; `None` = no upper bound). With a finite cap a paste that never expires is
/// refused (D90 (2)): `400 bad_request {reason: "paste_lifetime_cap", max_lifetime_s}`.
fn check_expiry_max(
    expires_at: Option<u64>,
    now: i64,
    max_ms: Option<i64>,
) -> ApiResult<Option<i64>> {
    let Some(e) = expires_at else {
        return match max_ms {
            None => Ok(None),
            Some(m) => Err(never_refused(m)),
        };
    };
    let e = i64::try_from(e).map_err(|_| bad("expires_at"))?;
    if e < now + MIN_LIFETIME_MS || max_ms.is_some_and(|m| e > now.saturating_add(m)) {
        return Err(bad("expires_at"));
    }
    Ok(Some(e))
}

/// The refusal of a never-expiring paste under a finite `paste.max_lifetime` (D90 (2), api.md §18.4).
fn never_refused(max_ms: i64) -> ApiError {
    ApiError::bad_request()
        .with_message("This server limits how long a paste may live: choose a lifetime.")
        .with_details(json!({ "reason": "paste_lifetime_cap", "max_lifetime_s": max_ms / 1000 }))
}

/// Notifies the account's sockets after a committed change.
fn nudge(state: &AppState, ctx: &SessionCtx, seq: Option<u64>) {
    if let Some(seq) = seq {
        state.paste_hub.paste(&ctx.account_id, seq);
    }
}

// --- create -----------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateReq {
    paste_id: PasteId,
    paste_root_epoch: u32,
    #[serde(default)]
    target_device_id: Option<DeviceId>,
    client_created_at: u64,
    #[serde(default)]
    expires_at: Option<u64>,
    burn: bool,
    pinned: bool,
    record: B64Bytes,
    #[serde(default)]
    blob_size: Option<u64>,
}

fn same_paste(
    row: &PasteRow,
    req: &CreateReq,
    record: &[u8],
    stored: &[u8],
    ctx: &SessionCtx,
) -> bool {
    row.account_id == ctx.account_id
        && row.sender_device_id == ctx.device_id
        && row.target_device_id == req.target_device_id
        && row.paste_root_epoch == req.paste_root_epoch
        && u64::try_from(row.client_created_at).ok() == Some(req.client_created_at)
        && row.expires_at.and_then(|e| u64::try_from(e).ok()) == req.expires_at
        && row.burn == req.burn
        && row.pinned == req.pinned
        && row.blob_size == req.blob_size
        && stored == record
}

fn created_body(row: &PasteRow) -> Value {
    if row.state == PasteState::Uploading {
        json!({ "header": row.header(false), "received": row.received })
    } else {
        json!({ "header": row.header(false) })
    }
}

/// `POST /v1/pastes` (api.md §18.4 "Create").
pub(crate) async fn create(
    a: Authed,
    State(state): State<AppState>,
    ApiJson(req): ApiJson<CreateReq>,
) -> ApiResult<Response> {
    require_paste_session(&a)?;
    let now = state.now();
    state
        .throttle
        .check(ThrottleKind::PasteCreate, &throttle_key(&a), now)?;
    let client_created_at =
        i64::try_from(req.client_created_at).map_err(|_| bad("client_created_at"))?;
    if (client_created_at - now).abs() > CLIENT_SKEW_MS {
        return Err(bad("client_created_at"));
    }
    let max_life = state.config.policy.paste_max_lifetime_s.map(|s| s * 1000);
    let expires_at = check_expiry_max(req.expires_at, now, max_life)?;
    let rlen = req.record.0.len();
    if rlen > PASTE_RECORD_MAX {
        return Err(too_large("paste_record"));
    }
    if rlen < PASTE_RECORD_MIN {
        return Err(bad("record"));
    }
    if let Some(b) = req.blob_size {
        let plain = plaintext_len(b).ok_or_else(|| bad("blob_size"))?;
        if plain > state.config.paste.max_file_bytes {
            return Err(too_large("paste_file"));
        }
    }
    let limits = state.config.paste;
    let ctx = a.0.clone();
    let (row, fresh, seq) = state
        .db
        .write(move |c| {
            if let Some(existing) = store::get(c, &req.paste_id)? {
                // Resume: the same id with identical fields answers its current state; anything else
                // (another account's id included) is a different upload. An unfinished upload
                // resumes only in the session that started it (only that one may upload).
                let stored = store::record(c, &req.paste_id)?;
                let resumable = match existing.state {
                    PasteState::Complete => true,
                    PasteState::Uploading => existing.sender_session_id == ctx.session_id,
                    PasteState::Taken => false,
                };
                if resumable && same_paste(&existing, &req, &req.record.0, &stored, &ctx) {
                    return Ok((existing, false, None));
                }
                return Err(
                    ApiError::conflict("upload_conflict", "A paste with this id exists.")
                        .with_details(json!({ "state": null, "received": null })),
                );
            }
            let stored_epoch = store::root(c, &ctx.account_id)?.map(|r| r.1);
            if stored_epoch != Some(req.paste_root_epoch) {
                return Err(ApiError::conflict(
                    "paste_root_epoch",
                    "The paste root epoch is not the stored one.",
                )
                .with_details(json!({ "paste_root_epoch": stored_epoch })));
            }
            if let Some(t) = &req.target_device_id {
                match devices::get_for_account(c, &ctx.account_id, t)? {
                    Some(d) if !d.is_revoked() => {}
                    _ => return Err(bad("target_device_id")),
                }
            }
            let (count, bytes) = store::usage(c, &ctx.account_id)?;
            if count >= limits.max_live {
                return Err(too_large("paste_count"));
            }
            let new_bytes = (rlen as u64).saturating_add(req.blob_size.unwrap_or(0));
            if bytes.saturating_add(new_bytes) > limits.account_bytes {
                return Err(too_large("paste_bytes"));
            }
            let complete = req.blob_size.is_none();
            let blob_size = req
                .blob_size
                .map(i64::try_from)
                .transpose()
                .map_err(|_| bad("blob_size"))?;
            c.execute(
                "INSERT INTO pastes (paste_id, account_id, sender_device_id, target_device_id,
                     paste_root_epoch, client_created_at, created_at, expires_at, burn, pinned,
                     record, blob_size, received, state, updated_at, sender_session_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 0, ?13, ?14, ?15)",
                params![
                    &req.paste_id.as_bytes()[..],
                    &ctx.account_id.as_bytes()[..],
                    &ctx.device_id.as_bytes()[..],
                    req.target_device_id.as_ref().map(|d| d.as_bytes().to_vec()),
                    i64::from(req.paste_root_epoch),
                    client_created_at,
                    complete.then_some(now),
                    expires_at,
                    i64::from(req.burn),
                    i64::from(req.pinned),
                    &req.record.0,
                    blob_size,
                    if complete { "complete" } else { "uploading" },
                    now,
                    &ctx.session_id.as_bytes()[..]
                ],
            )?;
            let seq = if complete {
                Some(store::bump_seq(c, &ctx.account_id)?)
            } else {
                None
            };
            let row = store::get(c, &req.paste_id)?.ok_or_else(ApiError::internal)?;
            Ok((row, true, seq))
        })
        .await?;
    nudge(&state, &a, seq);
    let status = if fresh {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok(json_response(status, &created_body(&row)))
}

// --- upload -----------------------------------------------------------------------------------------

/// The row for an upload step: the account's, created by this session (api.md §18.4: only the
/// sender's session may upload; any other session, of the same device too, sees no upload, `404`).
fn upload_row(c: &rusqlite::Connection, id: &PasteId, ctx: &SessionCtx) -> ApiResult<PasteRow> {
    let row = store::get_own(c, id, &ctx.account_id)?;
    if row.sender_session_id != ctx.session_id || row.blob_size.is_none() {
        return Err(ApiError::not_found());
    }
    Ok(row)
}

/// `PUT /v1/pastes/{id}/parts/{n}` (api.md §18.4, rules of §6).
pub(crate) async fn upload_part(
    a: Authed,
    State(state): State<AppState>,
    ApiPath(p): ApiPath<PartPath>,
    req: Request,
) -> ApiResult<Response> {
    require_paste_session(&a)?;
    if !is_octet_stream(req.headers()) {
        return Err(
            ApiError::bad_request().with_message("Expected an application/octet-stream body.")
        );
    }
    let _busy = Busy::try_take(p.id.as_bytes()).ok_or_else(busy_error)?;
    let ctx = a.0.clone();
    let id = p.id;
    let row = state.db.read(move |c| upload_row(c, &id, &ctx)).await?;
    let size = row.blob_size.unwrap_or(0);
    if row.state != PasteState::Uploading
        || row.received % ATTACHMENT_PART_SIZE != 0
        || p.n != row.received / ATTACHMENT_PART_SIZE
        || row.received >= size
    {
        return Err(conflict(&row));
    }
    let expected = (size - row.received).min(ATTACHMENT_PART_SIZE);
    match content_length(req.headers()) {
        Some(n) if n > expected => {
            return Err(ApiError::too_large().with_details(json!({ "expected": expected })));
        }
        Some(n) if n < expected => {
            return Err(ApiError::bad_request()
                .with_message("Part has the wrong length.")
                .with_details(json!({ "expected": expected })));
        }
        _ => {}
    }
    let bytes = body_bytes(req).await?;
    if bytes.len() as u64 != expected {
        return Err(if bytes.len() as u64 > expected {
            ApiError::too_large()
        } else {
            ApiError::bad_request().with_message("Part has the wrong length.")
        }
        .with_details(json!({ "expected": expected })));
    }
    if p.n == 0 && !header_ok(&bytes) {
        return Err(ApiError::bad_request().with_message("Not a paste blob (magic/format)."));
    }
    state.throttle.consume(
        ThrottleKind::AttachmentBytes,
        &throttle_key(&a),
        expected,
        state.now(),
    )?;
    let blobs = state.paste_blobs.clone();
    let received = row.received;
    let written = blocking(move || write_part(&blobs, id.as_bytes(), received, &bytes)).await?;
    let now = state.now();
    let Some(new_len) = written else {
        let blobs = state.paste_blobs.clone();
        blocking(move || blobs.remove_part(id.as_bytes())).await?;
        state
            .db
            .write(move |c| {
                c.execute(
                    "UPDATE pastes SET received = 0, updated_at = ?2 WHERE paste_id = ?1",
                    params![&id.as_bytes()[..], now],
                )?;
                Ok(())
            })
            .await?;
        let mut r = row;
        r.received = 0;
        return Err(conflict(&r));
    };
    let new = i64::try_from(new_len).map_err(|_| ApiError::internal())?;
    let changed = state
        .db
        .write(move |c| {
            Ok(c.execute(
                "UPDATE pastes SET received = ?2, updated_at = ?3
                 WHERE paste_id = ?1 AND state = 'uploading' AND received = ?4",
                params![
                    &id.as_bytes()[..],
                    new,
                    now,
                    i64::try_from(received).unwrap_or(-1)
                ],
            )?)
        })
        .await?;
    if changed != 1 {
        return Err(ApiError::not_found());
    }
    Ok(json_response(
        StatusCode::OK,
        &json!({ "received": new_len }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompleteReq {
    blob_hash: B64<32>,
}

/// `POST /v1/pastes/{id}/complete` (api.md §18.4, §6): verify, promote, then the paste is complete.
pub(crate) async fn complete(
    a: Authed,
    State(state): State<AppState>,
    ApiPath(p): ApiPath<IdPath>,
    ApiJson(req): ApiJson<CompleteReq>,
) -> ApiResult<Response> {
    require_paste_session(&a)?;
    let _busy = Busy::try_take(p.id.as_bytes()).ok_or_else(busy_error)?;
    let ctx = a.0.clone();
    let id = p.id;
    let row = state.db.read(move |c| upload_row(c, &id, &ctx)).await?;
    let wanted = req.blob_hash.0;
    if row.state != PasteState::Uploading {
        // Idempotent for the same hash while the paste is live.
        return if row.state == PasteState::Complete && row.blob_hash == Some(wanted) {
            Ok(json_response(
                StatusCode::OK,
                &json!({ "header": row.header(false) }),
            ))
        } else {
            Err(conflict(&row))
        };
    }
    let size = row.blob_size.unwrap_or(0);
    if row.received != size {
        return Err(conflict(&row));
    }
    let blobs = state.paste_blobs.clone();
    let verdict =
        blocking(move || verify_and_promote(&blobs, id.as_bytes(), size, &wanted)).await?;
    let now = state.now();
    if let Verify::Bad(reason) = verdict {
        let blobs = state.paste_blobs.clone();
        blocking(move || {
            blobs.remove_part(id.as_bytes())?;
            blobs.remove_blob(id.as_bytes())
        })
        .await?;
        state
            .db
            .write(move |c| {
                c.execute(
                    "UPDATE pastes SET received = 0, updated_at = ?2
                     WHERE paste_id = ?1 AND state = 'uploading'",
                    params![&id.as_bytes()[..], now],
                )?;
                Ok(())
            })
            .await?;
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "blob_invalid",
            "Upload doesn't match its hash or isn't a paste blob; start again.",
        )
        .with_details(json!({ "reason": reason, "received": 0 })));
    }
    let account = a.account_id;
    let (row, seq) = state
        .db
        .write(move |c| {
            let n = c.execute(
                "UPDATE pastes SET state = 'complete', blob_hash = ?2, created_at = ?3,
                     updated_at = ?3
                 WHERE paste_id = ?1 AND state = 'uploading'",
                params![&id.as_bytes()[..], &wanted[..], now],
            )?;
            if n != 1 {
                return Err(ApiError::not_found());
            }
            let seq = store::bump_seq(c, &account)?;
            Ok((store::get(c, &id)?.ok_or_else(ApiError::internal)?, seq))
        })
        .await?;
    nudge(&state, &a, Some(seq));
    Ok(json_response(
        StatusCode::OK,
        &json!({ "header": row.header(false) }),
    ))
}

// --- read -------------------------------------------------------------------------------------------

/// `GET /v1/pastes` (api.md §18.4 "List").
pub(crate) async fn list(a: Authed, State(state): State<AppState>) -> ApiResult<ApiJson<Value>> {
    require_paste_session(&a)?;
    let account = a.account_id;
    let now = state.now();
    let (seq, rows) = state
        .db
        .read(move |c| {
            Ok((
                store::seq(c, &account)?,
                store::list_live(c, &account, now)?,
            ))
        })
        .await?;
    let pastes: Vec<Value> = rows.iter().map(|r| r.header(false)).collect();
    Ok(ApiJson(json!({ "seq": seq, "pastes": pastes })))
}

fn one_time() -> ApiError {
    ApiError::conflict("paste_one_time", "One-time paste: take it.")
}

/// `GET /v1/pastes/{id}` (api.md §18.4 "Get").
pub(crate) async fn get_one(
    a: Authed,
    State(state): State<AppState>,
    ApiPath(p): ApiPath<IdPath>,
) -> ApiResult<ApiJson<Value>> {
    require_paste_session(&a)?;
    let account = a.account_id;
    let now = state.now();
    let id = p.id;
    let (row, record) = state
        .db
        .read(move |c| {
            let row = store::get_own(c, &id, &account)?;
            if !row.live(now) {
                return Err(ApiError::not_found());
            }
            if row.burn {
                return Err(one_time());
            }
            let record = store::record(c, &id)?;
            Ok((row, record))
        })
        .await?;
    Ok(ApiJson(
        json!({ "header": row.header(false), "record": encode_b64url(&record) }),
    ))
}

/// `POST /v1/pastes/{id}/take` (api.md §18.4 "Take"): one transaction returns the record and removes
/// the paste (a one-time file keeps its blob for the taking session, 10 min).
pub(crate) async fn take(
    a: Authed,
    State(state): State<AppState>,
    ApiPath(p): ApiPath<IdPath>,
) -> ApiResult<ApiJson<Value>> {
    require_paste_session(&a)?;
    let ctx = a.0.clone();
    let now = state.now();
    let id = p.id;
    let (row, record, seq) = state
        .db
        .write(move |c| {
            let row = store::get_own(c, &id, &ctx.account_id)?;
            if !row.live(now) {
                return Err(ApiError::not_found());
            }
            if !row.burn {
                return Err(ApiError::conflict(
                    "paste_not_one_time",
                    "Not a one-time paste.",
                ));
            }
            let record = store::record(c, &id)?;
            if row.blob_size.is_some() {
                c.execute(
                    "UPDATE pastes SET state = 'taken', taken_session_id = ?2, taken_at = ?3,
                         record = x'', updated_at = ?3
                     WHERE paste_id = ?1",
                    params![&id.as_bytes()[..], &ctx.session_id.as_bytes()[..], now],
                )?;
            } else {
                store::delete(c, &id)?;
            }
            let seq = store::bump_seq(c, &ctx.account_id)?;
            audit_ok(c, &ctx, now, "paste_taken", json!({ "paste_id": id }))?;
            Ok((row, record, seq))
        })
        .await?;
    nudge(&state, &a, Some(seq));
    Ok(ApiJson(
        json!({ "header": row.header(true), "record": encode_b64url(&record) }),
    ))
}

/// `GET /v1/pastes/{id}/blob` (api.md §18.4 "Download", served as §6).
pub(crate) async fn download(
    a: Authed,
    State(state): State<AppState>,
    ApiPath(p): ApiPath<IdPath>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    require_paste_session(&a)?;
    let account = a.account_id;
    let session = a.session_id;
    let now = state.now();
    let id = p.id;
    let row = state
        .db
        .read(move |c| store::get_own(c, &id, &account))
        .await?;
    let allowed = match row.state {
        PasteState::Complete if row.live(now) => {
            if row.burn {
                return Err(one_time());
            }
            true
        }
        PasteState::Taken => {
            row.taken_session_id == Some(session)
                && row.taken_at.is_some_and(|t| now < t + TAKEN_BLOB_MS)
        }
        _ => false,
    };
    let (Some(size), Some(hash)) = (row.blob_size, row.blob_hash) else {
        return Err(ApiError::not_found());
    };
    if !allowed {
        return Err(ApiError::not_found());
    }
    serve_blob(
        &state,
        state.paste_blobs.clone(),
        *id.as_bytes(),
        size,
        &hash,
        &headers,
        &throttle_key(&a),
    )
    .await
}

// --- change -----------------------------------------------------------------------------------------

/// A field that distinguishes "absent" (`None`) from `null` (`Some(None)`).
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateReq {
    #[serde(default)]
    pinned: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    expires_at: Option<Option<u64>>,
}

/// `PATCH /v1/pastes/{id} {pinned?, expires_at?}` (api.md §18.4 "Update").
pub(crate) async fn update(
    a: Authed,
    State(state): State<AppState>,
    ApiPath(p): ApiPath<IdPath>,
    ApiJson(req): ApiJson<UpdateReq>,
) -> ApiResult<ApiJson<Value>> {
    require_paste_session(&a)?;
    if req.pinned.is_none() && req.expires_at.is_none() {
        return Err(bad("empty"));
    }
    let now = state.now();
    let max_life = state.config.policy.paste_max_lifetime_s.map(|s| s * 1000);
    let expires = req
        .expires_at
        .map(|e| check_expiry_max(e, now, max_life))
        .transpose()?;
    let account = a.account_id;
    let id = p.id;
    let (row, seq) = state
        .db
        .write(move |c| {
            let row = store::get_own(c, &id, &account)?;
            if !row.live(now) {
                return Err(ApiError::not_found());
            }
            if let Some(pinned) = req.pinned {
                c.execute(
                    "UPDATE pastes SET pinned = ?2, updated_at = ?3 WHERE paste_id = ?1",
                    params![&id.as_bytes()[..], i64::from(pinned), now],
                )?;
            }
            if let Some(e) = expires {
                c.execute(
                    "UPDATE pastes SET expires_at = ?2, updated_at = ?3 WHERE paste_id = ?1",
                    params![&id.as_bytes()[..], e, now],
                )?;
            }
            let seq = store::bump_seq(c, &account)?;
            Ok((store::get(c, &id)?.ok_or_else(ApiError::internal)?, seq))
        })
        .await?;
    nudge(&state, &a, Some(seq));
    Ok(ApiJson(json!({ "header": row.header(false) })))
}

/// `DELETE /v1/pastes/{id}` (api.md §18.4 "Delete"): any device of the account, also an unfinished
/// upload or an expired paste the GC hasn't removed yet; a taken one-time paste is already gone (404).
pub(crate) async fn delete(
    a: Authed,
    State(state): State<AppState>,
    ApiPath(p): ApiPath<IdPath>,
) -> ApiResult<Response> {
    require_paste_session(&a)?;
    let _busy = Busy::try_take(p.id.as_bytes()).ok_or_else(busy_error)?;
    let account = a.account_id;
    let id = p.id;
    let seq = state
        .db
        .write(move |c| {
            let row = store::get_own(c, &id, &account)?;
            if row.state == PasteState::Taken {
                return Err(ApiError::not_found());
            }
            store::delete(c, &id)?;
            store::bump_seq(c, &account)
        })
        .await?;
    nudge(&state, &a, Some(seq));
    remove_files(&state, vec![*id.as_bytes()]).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_bounds() {
        let now = 1_000_000_000;
        // D90 (2): a finite cap refuses "never"; only the `never` cap allows it.
        let err = check_expiry(None, now).unwrap_err();
        let d = err.details.clone().unwrap();
        assert_eq!(d["reason"], "paste_lifetime_cap");
        assert_eq!(d["max_lifetime_s"], 366 * 86_400);
        assert_eq!(check_expiry_max(None, now, None).unwrap(), None);
        assert!(check_expiry_max(Some(1 << 60), now, None).is_ok());
        assert!(check_expiry(Some((now + MIN_LIFETIME_MS - 1) as u64), now).is_err());
        assert!(check_expiry(Some((now + MIN_LIFETIME_MS) as u64), now).is_ok());
        assert!(check_expiry(Some((now + MAX_LIFETIME_MS) as u64), now).is_ok());
        assert!(check_expiry(Some((now + MAX_LIFETIME_MS + 1) as u64), now).is_err());
        assert!(check_expiry(Some(u64::MAX), now).is_err());
    }
}
