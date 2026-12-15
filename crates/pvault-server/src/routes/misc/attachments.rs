//! Attachments (api.md §6, crypto §6, data-model §5.2–§5.4; §8 rows 36–40).
//!
//! | Route | Role | Idempotency-Key |
//! |---|---|---|
//! | `POST /v1/vaults/{vault_id}/attachments {attachment_id, item_id, size}` | N | required |
//! | `PUT /v1/attachments/{id}/parts/{n}` (bytes) | N | optional |
//! | `POST /v1/attachments/{id}/complete {blob_hash}` | N | optional |
//! | `GET /v1/attachments/{id}` (`Range`) | any | — |
//! | `DELETE /v1/attachments/{id}` | N | optional |
//!
//! **Access.** Upload, complete and abort need a `write`/`owner` grant on the attachment's vault; a
//! download needs any grant. An id the caller can't see is `404 not_found`.
//!
//! **Sizes.** `size` is the STREAM blob's length (crypto §6). It must be the length of a canonical blob
//! (`pvault_core::attachment::plaintext_len`, else 400) of at most 256 MiB plaintext (else 413
//! `too_large`, `details.limit = "attachment"`), and the vault owner's attachments (every state) plus
//! `size` must stay within 10 GiB (413, `details.limit = "attachments_per_account"`), all checked
//! before anything is written. Part `n` is the bytes `[n·8 MiB, min(size, (n+1)·8 MiB))`, exactly
//! that long, and must be the next one (`n = received / 8 MiB`); the declared `Content-Length` is
//! checked before the body is read. Part bytes, and download bytes, count against the session's
//! `AttachmentBytes` throttle (2 GiB / h) before they are written or sent.
//!
//! **Integrity.** Part 0 must start with the blob header magic `PVA1` and format `0x01`. At
//! `complete`, the server hashes the whole upload (SHA-256), compares it with `blob_hash` and with the
//! length, and only then moves the file to its final path (atomic rename) and marks the row
//! `complete`. A mismatch discards the upload (`received = 0`) and answers `422 blob_invalid`.
//! (api.md §6 says "hashes incrementally"; one pass at `complete` is used instead because a hash state
//! held in memory between parts wouldn't survive a restart in the middle of a resumable upload.)
//!
//! **Concurrency and crashes.** One request at a time per attachment (a second one gets `409
//! upload_conflict`). A part is written as "truncate the file to `received`, append, fsync, then
//! advance `received`", so a crash between the write and the DB update only leaves bytes that the
//! next attempt truncates away. Rows are deleted before their files; files left by a crash are swept
//! by the GC job.
//!
//! **GC** (api.md §6): `uploading` with no activity for 24 h, `complete` and unlinked for 24 h, and
//! `orphan` for 24 h → files and row deleted; stray files without a row, older than 24 h, too. An
//! `orphan` whose item is still live waits [`ORPHAN_LIVE_ITEM_GRACE_MS`] (7 days) instead: a client
//! that unlisted it by mistake can list it again (sync accepts an `orphan` of the same item).
//! Linking (`linked`/`orphan`) belongs to the vault commit (sync).

use std::collections::HashSet;
use std::io::{self, Read, Seek, SeekFrom};
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::handler::Handler;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use hyper::body::Frame;
use pvault_core::attachment::{HEADER_LEN, MAGIC, blob_len, plaintext_len};
use pvault_core::encoding::{AttachmentId, FMT_V1, ItemId, VaultId, encode_b64url};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::auth::session::{Authed, SessionCtx};
use crate::blobs::BlobStore;
use crate::error::{ApiError, ApiResult};
use crate::http::encoding::{ApiJson, ApiPath, B64, body_bytes, json_response};
use crate::http::limits::{
    ATTACHMENT_MAX, ATTACHMENT_PART_SIZE, ATTACHMENTS_PER_ACCOUNT, BODY_ATTACHMENT_PART,
    BODY_DEFAULT,
};
use crate::http::ratelimit::ThrottleKind;
use crate::http::role::{AnyRole, NativeOnly};
use crate::state::AppState;

/// GC age for every state (api.md §6: 24 h).
pub const GC_AGE_MS: i64 = 24 * 3_600_000;
/// GC age of an `orphan` attachment whose item is still live (not deleted): 7 days.
pub const ORPHAN_LIVE_ITEM_GRACE_MS: i64 = 7 * 24 * 3_600_000;
/// Download read size.
const READ_CHUNK: usize = 64 << 10;

pub(super) fn router() -> Router<AppState> {
    use crate::http::idempotency::{optional, optional_checked, required};
    Router::new()
        .route(
            "/v1/vaults/{vault_id}/attachments",
            post(create)
                .layer(DefaultBodyLimit::max(BODY_DEFAULT))
                .layer(axum::middleware::from_fn(required::<BODY_DEFAULT>)),
        )
        .route(
            "/v1/attachments/{id}/parts/{n}",
            put(upload_part)
                .layer(DefaultBodyLimit::max(BODY_ATTACHMENT_PART))
                // Audit run 1 (review of C4): the role before an 8 MiB part is read.
                .layer(axum::middleware::from_fn(
                    optional_checked::<BODY_ATTACHMENT_PART, NativeOnly, false>,
                )),
        )
        .route(
            "/v1/attachments/{id}/complete",
            post(complete)
                .layer(DefaultBodyLimit::max(BODY_DEFAULT))
                .layer(axum::middleware::from_fn(optional::<BODY_DEFAULT>)),
        )
        .route(
            "/v1/attachments/{id}",
            get(download).delete(abort.layer(axum::middleware::from_fn(optional::<BODY_DEFAULT>))),
        )
}

// --- state ------------------------------------------------------------------------------------------

/// `attachments.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttState {
    /// Parts arriving.
    Uploading,
    /// Verified, not yet referenced by an item.
    Complete,
    /// Referenced by a live item (set by the vault commit).
    Linked,
    /// No longer referenced (set by the vault commit).
    Orphan,
}

impl AttState {
    /// Stored string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Uploading => "uploading",
            Self::Complete => "complete",
            Self::Linked => "linked",
            Self::Orphan => "orphan",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "uploading" => Self::Uploading,
            "complete" => Self::Complete,
            "linked" => Self::Linked,
            "orphan" => Self::Orphan,
            _ => return None,
        })
    }
}

/// An `attachments` row with the caller's role on its vault.
#[derive(Debug, Clone)]
struct Row {
    vault_id: VaultId,
    item_id: ItemId,
    size: u64,
    blob_hash: Option<[u8; 32]>,
    state: AttState,
    received: u64,
}

/// The caller's grant role on a live vault.
fn vault_role(c: &Connection, vault: &VaultId, ctx: &SessionCtx) -> ApiResult<Option<String>> {
    Ok(c.query_row(
        "SELECT g.role FROM vault_grants g JOIN vaults v ON v.vault_id = g.vault_id
         WHERE g.vault_id = ?1 AND g.account_id = ?2 AND v.deleted_at IS NULL",
        params![&vault.as_bytes()[..], &ctx.account_id.as_bytes()[..]],
        |r| r.get(0),
    )
    .optional()?)
}

fn can_write(role: &str) -> bool {
    role == "owner" || role == "write"
}

fn bad_row() -> ApiError {
    tracing::error!("attachments row does not parse");
    ApiError::internal()
}

fn get_row(c: &Connection, id: &AttachmentId) -> ApiResult<Option<Row>> {
    let r = c
        .query_row(
            "SELECT vault_id, item_id, size, blob_hash, state, received FROM attachments
             WHERE attachment_id = ?1",
            [&id.as_bytes()[..]],
            |r| {
                Ok((
                    crate::db::get_id::<VaultId>(r, "vault_id")?,
                    crate::db::get_id::<ItemId>(r, "item_id")?,
                    r.get::<_, i64>("size")?,
                    crate::db::get_opt_array::<32>(r, "blob_hash")?,
                    r.get::<_, String>("state")?,
                    r.get::<_, i64>("received")?,
                ))
            },
        )
        .optional()?;
    let Some((vault_id, item_id, size, blob_hash, state, received)) = r else {
        return Ok(None);
    };
    Ok(Some(Row {
        vault_id,
        item_id,
        size: u64::try_from(size).map_err(|_| bad_row())?,
        blob_hash,
        state: AttState::parse(&state).ok_or_else(bad_row)?,
        received: u64::try_from(received).map_err(|_| bad_row())?,
    }))
}

/// The row if the caller may see it (any grant; `write` additionally needs a writing role). Unknown
/// and invisible ids are both `404`.
fn visible_row(c: &Connection, id: &AttachmentId, ctx: &SessionCtx, write: bool) -> ApiResult<Row> {
    let row = get_row(c, id)?.ok_or_else(ApiError::not_found)?;
    let role = vault_role(c, &row.vault_id, ctx)?.ok_or_else(ApiError::not_found)?;
    if write && !can_write(&role) {
        return Err(ApiError::forbidden().with_details(json!({ "reason": "vault_role" })));
    }
    Ok(row)
}

fn conflict(row: &Row) -> ApiError {
    ApiError::conflict("upload_conflict", "Upload is not in the expected state.")
        .with_details(json!({ "state": row.state.as_str(), "received": row.received }))
}

fn throttle_key(ctx: &SessionCtx) -> String {
    ctx.session_id.to_b64url()
}

/// One request per attachment (or paste blob) at a time (process-wide; ids are random 128-bit).
pub(crate) struct Busy([u8; 16]);

fn busy_set() -> &'static Mutex<HashSet<[u8; 16]>> {
    static SET: OnceLock<Mutex<HashSet<[u8; 16]>>> = OnceLock::new();
    SET.get_or_init(Default::default)
}

impl Busy {
    /// Marks `id` busy, or `None` if another request holds it.
    pub(crate) fn try_take(id: &[u8; 16]) -> Option<Self> {
        let mut s = busy_set().lock().unwrap_or_else(|e| e.into_inner());
        s.insert(*id).then(|| Busy(*id))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        busy_set()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

fn busy_error() -> ApiError {
    ApiError::conflict(
        "upload_conflict",
        "Another request on this attachment is running.",
    )
    .with_details(json!({ "state": null, "received": null }))
}

/// Runs blob-store I/O on the blocking pool; an I/O error is logged (kind only) and answered 503.
pub(crate) async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> ApiResult<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(|e| {
            tracing::error!(kind = ?e.kind(), "blob store I/O failed");
            ApiError::unavailable()
        })
}

// --- create -----------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateReq {
    attachment_id: AttachmentId,
    item_id: ItemId,
    size: u64,
}

/// Largest blob the server accepts (the blob of a 256 MiB file).
pub const MAX_BLOB: u64 = match blob_len(ATTACHMENT_MAX) {
    Some(n) => n,
    None => 0,
};

/// Checks a declared blob size (before anything is stored).
pub fn check_size(size: u64) -> ApiResult<()> {
    if size > MAX_BLOB {
        return Err(ApiError::too_large().with_details(json!({ "limit": "attachment" })));
    }
    if plaintext_len(size).is_none() {
        return Err(
            ApiError::bad_request().with_message("Size is not a valid attachment blob length.")
        );
    }
    Ok(())
}

async fn create(
    a: Authed<NativeOnly>,
    State(state): State<AppState>,
    ApiPath(vault_id): ApiPath<VaultId>,
    ApiJson(req): ApiJson<CreateReq>,
) -> ApiResult<Response> {
    check_size(req.size)?;
    let ctx = a.0.clone();
    let now = state.now();
    let size = i64::try_from(req.size).map_err(|_| ApiError::too_large())?;
    let (row, fresh) = state
        .db
        .write(move |c| {
            let role = vault_role(c, &vault_id, &ctx)?.ok_or_else(ApiError::not_found)?;
            if !can_write(&role) {
                return Err(ApiError::forbidden().with_details(json!({ "reason": "vault_role" })));
            }
            if let Some(existing) = get_row(c, &req.attachment_id)? {
                // Resume: same declaration → current progress; anything else is a different upload.
                let same = existing.vault_id == vault_id
                    && existing.item_id == req.item_id
                    && existing.size == req.size;
                if !same {
                    return Err(ApiError::conflict(
                        "attachment_exists",
                        "An attachment with this id exists.",
                    ));
                }
                return Ok((existing, false));
            }
            // Quota: everything stored in the vaults the vault's owner owns.
            let owner: Option<Vec<u8>> = c
                .query_row(
                    "SELECT account_id FROM vault_grants WHERE vault_id = ?1 AND role = 'owner'",
                    [&vault_id.as_bytes()[..]],
                    |r| r.get(0),
                )
                .optional()?;
            let owner = owner.unwrap_or_else(|| ctx.account_id.as_bytes().to_vec());
            let used: i64 = c.query_row(
                "SELECT COALESCE(SUM(a.size), 0) FROM attachments a
                 JOIN vault_grants g ON g.vault_id = a.vault_id AND g.role = 'owner'
                 WHERE g.account_id = ?1",
                [&owner],
                |r| r.get(0),
            )?;
            if u64::try_from(used)
                .unwrap_or(u64::MAX)
                .saturating_add(req.size)
                > ATTACHMENTS_PER_ACCOUNT
            {
                return Err(ApiError::too_large()
                    .with_details(json!({ "limit": "attachments_per_account" })));
            }
            c.execute(
                "INSERT INTO attachments (attachment_id, vault_id, item_id, size, state, received,
                     created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 'uploading', 0, ?5, ?5)",
                params![
                    &req.attachment_id.as_bytes()[..],
                    &vault_id.as_bytes()[..],
                    &req.item_id.as_bytes()[..],
                    size,
                    now
                ],
            )?;
            Ok((
                Row {
                    vault_id,
                    item_id: req.item_id,
                    size: req.size,
                    blob_hash: None,
                    state: AttState::Uploading,
                    received: 0,
                },
                true,
            ))
        })
        .await?;
    let status = if fresh {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok(json_response(
        status,
        &json!({
            "attachment_id": req.attachment_id.to_b64url(),
            "state": row.state.as_str(),
            "received": row.received,
            "size": row.size,
        }),
    ))
}

// --- parts ------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct PartPath {
    id: AttachmentId,
    n: u64,
}

/// The declared `Content-Length`.
pub(crate) fn content_length(h: &HeaderMap) -> Option<u64> {
    h.get(header::CONTENT_LENGTH)?.to_str().ok()?.parse().ok()
}

/// Whether the body is declared `application/octet-stream`.
pub(crate) fn is_octet_stream(h: &HeaderMap) -> bool {
    h.get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/octet-stream"))
}

/// Writes one part: truncate to `received` (drops a crashed partial write), check the header on part
/// 0, append, fsync. Returns the new length.
pub(crate) fn write_part(
    blobs: &BlobStore,
    id: &[u8; 16],
    received: u64,
    bytes: &[u8],
) -> io::Result<Option<u64>> {
    let have = blobs.part_len(id)?;
    if have < received {
        // The file lost bytes the DB counted: the upload can't continue.
        return Ok(None);
    }
    if have > received {
        blobs.truncate_part(id, received)?;
    }
    blobs.append_part(id, bytes).map(Some)
}

/// Part 0 starts with the blob magic `PVA1` and format `0x01` (crypto §6).
pub(crate) fn header_ok(part0: &[u8]) -> bool {
    part0.len() >= HEADER_LEN && part0[..4] == MAGIC && part0[4] == FMT_V1
}

async fn upload_part(
    a: Authed<NativeOnly>,
    State(state): State<AppState>,
    ApiPath(p): ApiPath<PartPath>,
    req: Request,
) -> ApiResult<Response> {
    if !is_octet_stream(req.headers()) {
        return Err(
            ApiError::bad_request().with_message("Expected an application/octet-stream body.")
        );
    }
    let _busy = Busy::try_take(p.id.as_bytes()).ok_or_else(busy_error)?;
    let ctx = a.0.clone();
    let id = p.id;
    let row = state
        .db
        .read(move |c| visible_row(c, &id, &ctx, true))
        .await?;
    if row.state != AttState::Uploading {
        return Err(conflict(&row));
    }
    if row.received % ATTACHMENT_PART_SIZE != 0
        || p.n != row.received / ATTACHMENT_PART_SIZE
        || row.received >= row.size
    {
        return Err(conflict(&row));
    }
    let expected = (row.size - row.received).min(ATTACHMENT_PART_SIZE);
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
        return Err(ApiError::bad_request().with_message("Not an attachment blob (magic/format)."));
    }
    state.throttle.consume(
        ThrottleKind::AttachmentBytes,
        &throttle_key(&a),
        expected,
        state.now(),
    )?;

    let blobs = state.blobs.clone();
    let received = row.received;
    let written = blocking(move || write_part(&blobs, id.as_bytes(), received, &bytes)).await?;
    let now = state.now();
    let Some(new_len) = written else {
        // Reset the upload; the client starts again from part 0.
        let blobs = state.blobs.clone();
        blocking(move || blobs.remove_part(id.as_bytes())).await?;
        state
            .db
            .write(move |c| {
                c.execute(
                    "UPDATE attachments SET received = 0, updated_at = ?2 WHERE attachment_id = ?1",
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
                "UPDATE attachments SET received = ?2, updated_at = ?3
                 WHERE attachment_id = ?1 AND state = 'uploading' AND received = ?4",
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
        // Deleted meanwhile (abort/GC can't run concurrently under `Busy`, but be safe).
        return Err(ApiError::not_found());
    }
    Ok(json_response(
        StatusCode::OK,
        &json!({ "received": new_len }),
    ))
}

// --- complete ---------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompleteReq {
    blob_hash: B64<32>,
}

#[derive(Deserialize)]
struct IdPath {
    id: AttachmentId,
}

/// The verdict of [`verify_and_promote`].
pub(crate) enum Verify {
    /// Length, header and hash match; the file is at its final path.
    Ok,
    /// Mismatch (`missing`, `length`, `magic`, `hash`).
    Bad(&'static str),
}

/// Hashes the upload (the part file, or the final file if an earlier `complete` already moved it),
/// checks length, header and hash, and moves it to its final path.
pub(crate) fn verify_and_promote(
    blobs: &BlobStore,
    idb: &[u8; 16],
    size: u64,
    expected: &[u8; 32],
) -> io::Result<Verify> {
    let (path, promoted) = match std::fs::metadata(blobs.part_path(idb)) {
        Ok(_) => (blobs.part_path(idb), false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (blobs.final_path(idb), true),
        Err(e) => return Err(e),
    };
    let mut f = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Verify::Bad("missing")),
        Err(e) => return Err(e),
    };
    if f.metadata()?.len() != size {
        return Ok(Verify::Bad("length"));
    }
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut first = true;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if first {
            // `size` ≥ 40 (a canonical blob), and the first read of a regular file fills up to n.
            if !header_ok(&buf[..n]) {
                return Ok(Verify::Bad("magic"));
            }
            first = false;
        }
        h.update(&buf[..n]);
    }
    let got: [u8; 32] = h.finalize().into();
    if !bool::from(got.ct_eq(expected)) {
        return Ok(Verify::Bad("hash"));
    }
    if !promoted {
        blobs.promote(idb)?;
    }
    Ok(Verify::Ok)
}

async fn complete(
    a: Authed<NativeOnly>,
    State(state): State<AppState>,
    ApiPath(p): ApiPath<IdPath>,
    ApiJson(req): ApiJson<CompleteReq>,
) -> ApiResult<Response> {
    let _busy = Busy::try_take(p.id.as_bytes()).ok_or_else(busy_error)?;
    let ctx = a.0.clone();
    let id = p.id;
    let row = state
        .db
        .read(move |c| visible_row(c, &id, &ctx, true))
        .await?;
    let wanted = req.blob_hash.0;
    if row.state != AttState::Uploading {
        // Idempotent for the same hash.
        return if row.blob_hash == Some(wanted) {
            Ok(json_response(
                StatusCode::OK,
                &json!({ "state": row.state.as_str(), "blob_hash": encode_b64url(&wanted) }),
            ))
        } else {
            Err(conflict(&row))
        };
    }
    if row.received != row.size {
        return Err(conflict(&row));
    }
    let blobs = state.blobs.clone();
    let size = row.size;
    let verdict =
        blocking(move || verify_and_promote(&blobs, id.as_bytes(), size, &wanted)).await?;
    let now = state.now();
    if let Verify::Bad(reason) = verdict {
        let blobs = state.blobs.clone();
        blocking(move || {
            blobs.remove_part(id.as_bytes())?;
            blobs.remove_blob(id.as_bytes())
        })
        .await?;
        state
            .db
            .write(move |c| {
                c.execute(
                    "UPDATE attachments SET received = 0, updated_at = ?2
                     WHERE attachment_id = ?1 AND state = 'uploading'",
                    params![&id.as_bytes()[..], now],
                )?;
                Ok(())
            })
            .await?;
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "blob_invalid",
            "Upload doesn't match its hash or isn't an attachment blob; start again.",
        )
        .with_details(json!({ "reason": reason, "received": 0 })));
    }
    state
        .db
        .write(move |c| {
            c.execute(
                "UPDATE attachments SET state = 'complete', blob_hash = ?2, completed_at = ?3,
                     updated_at = ?3
                 WHERE attachment_id = ?1 AND state = 'uploading'",
                params![&id.as_bytes()[..], &wanted[..], now],
            )?;
            Ok(())
        })
        .await?;
    Ok(json_response(
        StatusCode::OK,
        &json!({ "state": "complete", "blob_hash": encode_b64url(&wanted) }),
    ))
}

// --- abort ------------------------------------------------------------------------------------------

async fn abort(
    a: Authed<NativeOnly>,
    State(state): State<AppState>,
    ApiPath(p): ApiPath<IdPath>,
) -> ApiResult<Response> {
    let _busy = Busy::try_take(p.id.as_bytes()).ok_or_else(busy_error)?;
    let ctx = a.0.clone();
    let id = p.id;
    state
        .db
        .write(move |c| {
            let row = visible_row(c, &id, &ctx, true)?;
            if !matches!(row.state, AttState::Uploading | AttState::Complete) {
                return Err(ApiError::conflict(
                    "attachment_linked",
                    "The attachment is linked to an item; delete it with the item.",
                )
                .with_details(json!({ "state": row.state.as_str() })));
            }
            c.execute(
                "DELETE FROM attachments WHERE attachment_id = ?1",
                [&id.as_bytes()[..]],
            )?;
            Ok(())
        })
        .await?;
    let blobs = state.blobs.clone();
    blocking(move || {
        blobs.remove_part(id.as_bytes())?;
        blobs.remove_blob(id.as_bytes())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// --- download ---------------------------------------------------------------------------------------

/// A parsed single byte range, inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    /// First byte.
    pub start: u64,
    /// Last byte.
    pub end: u64,
}

/// What a `Range` header asks for, against a body of `size` bytes (RFC 9110 §14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeAsk {
    /// No (usable) range: send everything.
    Full,
    /// One satisfiable range.
    Part(ByteRange),
    /// A syntactically valid range that can't be satisfied → 416.
    Unsatisfiable,
}

/// Parses `bytes=a-b`, `bytes=a-`, `bytes=-n`. Multiple ranges and malformed values are ignored
/// (`Full`), as RFC 9110 allows.
pub fn parse_range(v: Option<&str>, size: u64) -> RangeAsk {
    let Some(v) = v else { return RangeAsk::Full };
    let Some(spec) = v.trim().strip_prefix("bytes=") else {
        return RangeAsk::Full;
    };
    if spec.contains(',') {
        return RangeAsk::Full;
    }
    let Some((a, b)) = spec.trim().split_once('-') else {
        return RangeAsk::Full;
    };
    let num = |s: &str| -> Option<u64> {
        (!s.is_empty() && s.len() <= 19 && s.bytes().all(|c| c.is_ascii_digit()))
            .then(|| s.parse().ok())
            .flatten()
    };
    match (a.trim(), b.trim()) {
        ("", suffix) => match num(suffix) {
            None => RangeAsk::Full,
            Some(0) => RangeAsk::Unsatisfiable,
            Some(_) if size == 0 => RangeAsk::Unsatisfiable,
            Some(n) => RangeAsk::Part(ByteRange {
                start: size.saturating_sub(n),
                end: size - 1,
            }),
        },
        (start, end) => {
            let Some(start) = num(start) else {
                return RangeAsk::Full;
            };
            let end = if end.is_empty() {
                None
            } else {
                match num(end) {
                    Some(e) if e >= start => Some(e),
                    _ => return RangeAsk::Full,
                }
            };
            if start >= size {
                return RangeAsk::Unsatisfiable;
            }
            RangeAsk::Part(ByteRange {
                start,
                end: end.map_or(size - 1, |e| e.min(size - 1)),
            })
        }
    }
}

/// Streams `len` bytes of a file from `offset`, read on a blocking thread in 64 KiB chunks.
struct FileBody {
    rx: tokio::sync::mpsc::Receiver<io::Result<Bytes>>,
}

impl hyper::body::Body for FileBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        self.rx.poll_recv(cx).map(|o| o.map(|r| r.map(Frame::data)))
    }
}

fn stream_file(mut f: std::fs::File, offset: u64, len: u64) -> FileBody {
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tokio::task::spawn_blocking(move || {
        if let Err(e) = f.seek(SeekFrom::Start(offset)) {
            let _ = tx.blocking_send(Err(e));
            return;
        }
        let mut left = len;
        while left > 0 {
            let want = usize::try_from(left.min(READ_CHUNK as u64)).unwrap_or(READ_CHUNK);
            let mut buf = vec![0u8; want];
            match f.read_exact(&mut buf) {
                Ok(()) => {
                    left -= want as u64;
                    if tx.blocking_send(Ok(Bytes::from(buf))).is_err() {
                        return; // client went away
                    }
                }
                Err(e) => {
                    tracing::error!(kind = ?e.kind(), "attachment read failed");
                    let _ = tx.blocking_send(Err(e));
                    return;
                }
            }
        }
    });
    FileBody { rx }
}

fn etag(hash: &[u8; 32]) -> String {
    format!("\"{}\"", encode_b64url(hash))
}

async fn download(
    a: Authed<AnyRole>,
    State(state): State<AppState>,
    ApiPath(p): ApiPath<IdPath>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let ctx = a.0.clone();
    let id = p.id;
    let row = state
        .db
        .read(move |c| visible_row(c, &id, &ctx, false))
        .await?;
    let hash = match (row.state, row.blob_hash) {
        (AttState::Complete | AttState::Linked | AttState::Orphan, Some(h)) => h,
        _ => return Err(ApiError::not_found()),
    };
    serve_blob(
        &state,
        state.blobs.clone(),
        *id.as_bytes(),
        row.size,
        &hash,
        &headers,
        &throttle_key(&a),
    )
    .await
}

/// Serves a final blob as the attachment download does (api.md §6): `Range` / `If-Range`, `ETag` (the
/// blob hash), `no-store`, `nosniff`, `application/octet-stream`; the bytes sent count against the
/// session's `AttachmentBytes` throttle (`throttle_key`) first. Also used by paste blobs (api.md §18.4).
pub(crate) async fn serve_blob(
    state: &AppState,
    blobs: std::sync::Arc<BlobStore>,
    id: [u8; 16],
    size: u64,
    hash: &[u8; 32],
    headers: &HeaderMap,
    throttle_key: &str,
) -> ApiResult<Response> {
    let tag = etag(hash);
    let range_header = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    // If-Range with another validator → the whole body (RFC 9110 §13.1.5).
    let if_range_ok = headers
        .get(header::IF_RANGE)
        .is_none_or(|v| v.as_bytes() == tag.as_bytes());
    let ask = if if_range_ok {
        parse_range(range_header, size)
    } else {
        RangeAsk::Full
    };
    if ask == RangeAsk::Unsatisfiable {
        let mut r = ApiError::new(
            StatusCode::RANGE_NOT_SATISFIABLE,
            "range_not_satisfiable",
            "Range not satisfiable.",
        )
        .with_details(json!({ "size": size }))
        .into_response();
        if let Ok(v) = HeaderValue::from_str(&format!("bytes */{size}")) {
            r.headers_mut().insert(header::CONTENT_RANGE, v);
        }
        return Ok(r);
    }
    let (status, start, len) = match ask {
        RangeAsk::Part(r) => (StatusCode::PARTIAL_CONTENT, r.start, r.end - r.start + 1),
        _ => (StatusCode::OK, 0, size),
    };
    state.throttle.consume(
        ThrottleKind::AttachmentBytes,
        throttle_key,
        len,
        state.now(),
    )?;
    let file = blocking(move || {
        let f = blobs.open_blob(&id)?;
        if f.metadata()?.len() != size {
            return Err(io::Error::other("blob length differs from its row"));
        }
        Ok(f)
    })
    .await?;
    let mut r = Response::new(Body::new(stream_file(file, start, len)));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        h.insert(header::CONTENT_LENGTH, v);
    }
    if let Ok(v) = HeaderValue::from_str(&tag) {
        h.insert(header::ETAG, v);
    }
    if status == StatusCode::PARTIAL_CONTENT
        && let Ok(v) = HeaderValue::from_str(&format!("bytes {}-{}/{size}", start, start + len - 1))
    {
        h.insert(header::CONTENT_RANGE, v);
    }
    Ok(r)
}

// --- GC ---------------------------------------------------------------------------------------------

fn hex_id(name: &str) -> Option<[u8; 16]> {
    if name.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(name.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

fn older_than(meta: &std::fs::Metadata, cutoff: SystemTime) -> bool {
    meta.modified().is_ok_and(|m| m < cutoff)
}

/// Files under the blob dir whose id has no row and that are older than 24 h (left by a crash). Only
/// names the store itself creates are considered (`tmp/<32 hex>.part`, `<2 hex>/<32 hex>`); dot-entries
/// such as the backup job's `.backup-staging` directory are never entered or touched, and nothing is
/// recursed into.
pub(crate) fn stray_files(
    blobs: &BlobStore,
    has_row: &dyn Fn(&[u8; 16]) -> bool,
) -> io::Result<Vec<std::path::PathBuf>> {
    let cutoff = SystemTime::now() - Duration::from_millis(GC_AGE_MS as u64);
    let mut out = Vec::new();
    for e in std::fs::read_dir(blobs.root().join("tmp"))? {
        let e = e?;
        let name = e.file_name();
        if !e.file_type()?.is_file() {
            continue;
        }
        let Some(id) = name
            .to_str()
            .and_then(|n| n.strip_suffix(".part"))
            .and_then(hex_id)
        else {
            continue;
        };
        if !has_row(&id) && older_than(&e.metadata()?, cutoff) {
            out.push(e.path());
        }
    }
    for d in std::fs::read_dir(blobs.root())? {
        let d = d?;
        let dn = d.file_name();
        let Some(dn) = dn.to_str() else { continue };
        if dn.starts_with('.')
            || dn.len() != 2
            || !dn.bytes().all(|b| b.is_ascii_hexdigit())
            || !d.file_type()?.is_dir()
        {
            continue;
        }
        for e in std::fs::read_dir(d.path())? {
            let e = e?;
            if !e.file_type()?.is_file() {
                continue;
            }
            let Some(id) = e.file_name().to_str().and_then(hex_id) else {
                continue;
            };
            if !has_row(&id) && older_than(&e.metadata()?, cutoff) {
                out.push(e.path());
            }
        }
    }
    Ok(out)
}

/// One GC run (the job body; tests call it directly).
pub async fn gc(state: AppState) {
    let now = state.now();
    let cutoff = now - GC_AGE_MS;
    let live_cutoff = now - ORPHAN_LIVE_ITEM_GRACE_MS;
    let r = state
        .db
        .write(move |c| {
            let mut st = c.prepare(
                "DELETE FROM attachments WHERE
                     (state = 'uploading' AND COALESCE(updated_at, created_at) < ?1)
                  OR (state = 'complete' AND completed_at < ?1)
                  OR (state = 'orphan' AND orphaned_at < ?1 AND (orphaned_at < ?2 OR NOT EXISTS (
                         SELECT 1 FROM items i WHERE i.vault_id = attachments.vault_id
                           AND i.item_id = attachments.item_id AND i.deleted_at IS NULL)))
                 RETURNING attachment_id",
            )?;
            let ids = st
                .query_map(params![cutoff, live_cutoff], |r| {
                    crate::db::get_array::<16>(r, "attachment_id")
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(ids)
        })
        .await;
    let ids = match r {
        Ok(ids) => ids,
        Err(e) => {
            tracing::warn!(code = e.code, "attachment GC failed");
            return;
        }
    };
    let known: HashSet<[u8; 16]> = match state
        .db
        .read(|c| {
            let mut st = c.prepare("SELECT attachment_id FROM attachments")?;
            let ids = st
                .query_map([], |r| crate::db::get_array::<16>(r, "attachment_id"))?
                .collect::<Result<HashSet<_>, _>>()?;
            Ok(ids)
        })
        .await
    {
        Ok(k) => k,
        Err(e) => {
            tracing::warn!(code = e.code, "attachment GC failed");
            return;
        }
    };
    let blobs = state.blobs.clone();
    let res = tokio::task::spawn_blocking(move || -> io::Result<usize> {
        let mut removed = 0;
        for id in &ids {
            blobs.remove_part(id)?;
            blobs.remove_blob(id)?;
            removed += 1;
        }
        // Files deleted above have no row either; skip them in the sweep.
        for p in stray_files(&blobs, &|id| known.contains(id))? {
            match std::fs::remove_file(&p) {
                Ok(()) => removed += 1,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(removed)
    })
    .await;
    match res {
        Ok(Ok(n)) if n > 0 => tracing::info!(removed = n, "attachment GC"),
        Ok(Ok(_)) => {}
        Ok(Err(e)) => tracing::warn!(kind = ?e.kind(), "attachment GC file removal failed"),
        Err(_) => tracing::warn!("attachment GC task failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        use RangeAsk::*;
        let r = |s, e| Part(ByteRange { start: s, end: e });
        assert_eq!(parse_range(None, 100), Full);
        assert_eq!(parse_range(Some("bytes=0-9"), 100), r(0, 9));
        assert_eq!(parse_range(Some("bytes=10-"), 100), r(10, 99));
        assert_eq!(parse_range(Some("bytes=-10"), 100), r(90, 99));
        assert_eq!(parse_range(Some("bytes=-1000"), 100), r(0, 99));
        assert_eq!(parse_range(Some("bytes=90-1000"), 100), r(90, 99));
        assert_eq!(parse_range(Some("bytes=100-"), 100), Unsatisfiable);
        assert_eq!(parse_range(Some("bytes=-0"), 100), Unsatisfiable);
        assert_eq!(parse_range(Some("bytes=5-4"), 100), Full);
        assert_eq!(parse_range(Some("bytes=0-1,5-6"), 100), Full);
        assert_eq!(parse_range(Some("items=0-1"), 100), Full);
        assert_eq!(parse_range(Some("bytes=x-1"), 100), Full);
        assert_eq!(parse_range(Some("bytes=99999999999999999999-"), 100), Full);
    }

    #[test]
    fn sizes() {
        assert_eq!(MAX_BLOB, 24 + (256 << 20) + 4096 * 16);
        check_size(40).unwrap();
        check_size(MAX_BLOB).unwrap();
        assert_eq!(check_size(MAX_BLOB + 1).unwrap_err().code, "too_large");
        assert_eq!(check_size(39).unwrap_err().code, "bad_request");
        // An empty last chunk after a full one isn't canonical.
        assert_eq!(
            check_size(24 + 65_552 + 16).unwrap_err().code,
            "bad_request"
        );
    }

    #[test]
    fn hex_ids() {
        assert_eq!(hex_id("ab".repeat(16).as_str()), Some([0xab; 16]));
        assert_eq!(hex_id("zz".repeat(16).as_str()), None);
        assert_eq!(hex_id("ab"), None);
    }
}
