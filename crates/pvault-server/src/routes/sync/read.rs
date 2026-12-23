//! Reads (api.md §5.2): `GET /v1/sync`, `GET /v1/vaults/{vault_id}/items`,
//! `GET /v1/vaults/{vault_id}/manifests`. Open to every role and, per §4.7, to `recovery` and
//! `needs_security_keys` sessions (the session extractor enforces that list).

use axum::extract::State;
use pvault_core::encoding::{ItemId, decode_b64url, decode_b64url_array, encode_b64url};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

use super::store;
use super::verify;
use super::wire::{ItemRecordOut, ItemsQuery, ManifestsQuery, SyncQuery, VaultPath};
use crate::auth::session::Authed;
use crate::db::{accounts, events, get_id, manifests};
use crate::error::{ApiError, ApiResult};
use crate::http::encoding::{ApiJson, ApiPath, ApiQuery, B64Bytes};
use crate::http::limits;
use crate::state::AppState;

/// At most this many account events per `/v1/sync` (the client continues from the last id).
pub const EVENTS_PER_SYNC: u32 = 1000;
/// Soft byte budget of one items page: a page stops early (with `next_page`) once its records exceed it,
/// so 500 records of 1 MiB details can't make a 500 MiB response.
pub const ITEMS_PAGE_BYTES: usize = 16 << 20;

fn b64(v: &[u8]) -> String {
    encode_b64url(v)
}

/// The served account chain (api.md §5.2): every manifest with `seq > account_after`, or, when
/// `account_after` is above the head or `account_after_hash` doesn't match the stored manifest there,
/// the chain from the latest kind 0x02 (restore) manifest (`chain_from_restore`), else from seq 1.
fn account_chain(
    conn: &Connection,
    account: &pvault_core::encoding::AccountId,
    head_seq: i64,
    after: i64,
    after_hash: Option<[u8; 32]>,
) -> ApiResult<(Vec<String>, bool)> {
    let consistent = after <= head_seq
        && match after_hash {
            None => true,
            Some(_) if after == 0 => true,
            Some(h) => manifests::account_at(conn, account, after)?.is_some_and(|m| m.hash == h),
        };
    let (from, from_restore) = if consistent {
        (after, false)
    } else {
        let restore: Option<i64> = conn.query_row(
            "SELECT MAX(seq) FROM account_manifests WHERE account_id = ?1 AND kind = 2",
            [&account.as_bytes()[..]],
            |r| r.get(0),
        )?;
        match restore {
            Some(r) => (r - 1, true),
            None => (0, false),
        }
    };
    let chain = manifests::account_chain_after(conn, account, from)?
        .into_iter()
        .map(|m| b64(&m.manifest))
        .collect();
    Ok((chain, from_restore))
}

/// `GET /v1/sync?account_after=&account_after_hash=&events_after=` (api.md §5.2, §8 row 32).
pub async fn sync(
    State(state): State<AppState>,
    a: Authed,
    ApiQuery(q): ApiQuery<SyncQuery>,
) -> ApiResult<ApiJson<Value>> {
    let after = i64::try_from(q.account_after).map_err(|_| ApiError::bad_request())?;
    let after_hash = q
        .account_after_hash
        .as_deref()
        .map(decode_b64url_array::<32>)
        .transpose()
        .map_err(|_| ApiError::bad_request())?;
    let events_after = q.events_after.max(0);
    let account_id = a.account_id;
    let approver_view = a.role == crate::http::role::Role::Native
        && a.sign_alg == pvault_core::device::SignAlg::P256;
    let viewer = a.node.clone();
    let now = state.now();
    let out = state
        .db
        .read(move |c| {
            let acct = accounts::get(c, &account_id)?.ok_or_else(ApiError::unauthenticated)?;
            let head = manifests::account_head(c, &account_id)?.ok_or_else(|| {
                tracing::error!("account has no manifest");
                ApiError::internal()
            })?;
            let (chain, from_restore) = account_chain(c, &account_id, head.seq, after, after_hash)?;
            let vaults = store::live_vaults(c, &account_id)?
                .into_values()
                .map(|v| {
                    let h = verify::stored_vault_head(c, &v)?;
                    Ok(json!({
                        "vault_id": v.vault_id,
                        "role": v.role.as_str(),
                        "vault_key_epoch": v.vault_key_epoch,
                        "grant": b64(&v.grant),
                        "head_seq": v.head_seq,
                        "head_hash": b64(&h.hash),
                    }))
                })
                .collect::<ApiResult<Vec<_>>>()?;
            let evs = events::list_after(c, &account_id, events_after, EVENTS_PER_SYNC)?
                .into_iter()
                .map(|e| {
                    let detail: Value = serde_json::from_str(&e.detail).unwrap_or(Value::Null);
                    json!({ "id": e.id, "ts": e.ts, "kind": e.kind, "detail": detail })
                })
                .collect::<Vec<_>>();
            let keys: i64 = c.query_row(
                "SELECT COUNT(*) FROM webauthn_credentials WHERE account_id = ?1 AND active = 1",
                [&account_id.as_bytes()[..]],
                |r| r.get(0),
            )?;
            // Keyless accounts (api.md §19.2, crypto §26.4): open actions and, for devices that can
            // approve, waiting approvals. Keyed accounts' sync is unchanged.
            let keyless = crate::keyless::mode(c, &account_id)? == crate::keyless::Mode::Keyless;
            let keyless_view = if keyless {
                let actions = crate::db::actions::list(c, &account_id, true)?
                    .iter()
                    .map(|r| crate::routes::keyless::action_json(c, r))
                    .collect::<ApiResult<Vec<_>>>()?;
                let approvals = if approver_view {
                    crate::db::approvals::waiting(c, &account_id, now)?
                        .iter()
                        .map(|r| crate::keyless::approvals::approver_json(c, r, &viewer, now))
                        .collect::<ApiResult<Vec<_>>>()?
                } else {
                    Vec::new()
                };
                Some((actions, approvals))
            } else {
                None
            };
            let mut out = json!({
                "account": {
                    "account_id": account_id,
                    "state": acct.state.as_str(),
                    "kdf_params": b64(&acct.kdf_params),
                    "user_key_epoch": acct.user_key_epoch,
                    "recovery_gen": acct.recovery_gen,
                    "user_kem_pk": b64(&acct.user_kem_pk),
                    "user_ed25519_pk": b64(&acct.user_ed25519_pk),
                    "bundle_kek": b64(&acct.bundle_kek),
                    "bundle_recovery": b64(&acct.bundle_recovery),
                    "mp_max_age_s": acct.mp_max_age_s,
                    "head": b64(&head.manifest),
                    "chain": chain,
                    "chain_from_restore": from_restore,
                    "recovery": crate::routes::recovery::sync_view(c, &account_id, now)?,
                },
                "vaults": vaults,
                "events": evs,
                "security_key_count": keys,
                "backup": crate::routes::misc::backup::view(c)?,
                "server_time": now,
            });
            if let Some((actions, approvals)) = keyless_view {
                out["account"]["actions"] = json!(actions);
                out["account"]["approvals"] = json!(approvals);
            }
            Ok(out)
        })
        .await?;
    Ok(ApiJson(out))
}

/// Page cursor: `changed_seq u64 BE ‖ item_id (16)`, base64url.
fn encode_page(seq: i64, item: &ItemId) -> String {
    let mut v = Vec::with_capacity(24);
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(item.as_bytes());
    b64(&v)
}

fn decode_page(s: &str) -> ApiResult<(i64, [u8; 16])> {
    let v = decode_b64url(s).map_err(|_| ApiError::bad_request())?;
    if v.len() != 24 {
        return Err(ApiError::bad_request());
    }
    let mut seq = [0u8; 8];
    seq.copy_from_slice(&v[..8]);
    let mut id = [0u8; 16];
    id.copy_from_slice(&v[8..]);
    Ok((i64::from_be_bytes(seq), id))
}

/// `GET /v1/vaults/{vault_id}/items?since=&page=` (api.md §5.2, §8 row 33). Pages ordered by
/// `(changed_seq, item_id)`, ≤ 500 records; `since = 0` is the full fetch (live items only); a `since`
/// below the purged tombstones (180 d) or above the head → `410 cursor_expired`.
pub async fn items(
    State(state): State<AppState>,
    a: Authed,
    ApiPath(VaultPath { vault_id }): ApiPath<VaultPath>,
    ApiQuery(q): ApiQuery<ItemsQuery>,
) -> ApiResult<ApiJson<Value>> {
    let since = i64::try_from(q.since).map_err(|_| ApiError::bad_request())?;
    let page = q.page.as_deref().map(decode_page).transpose()?;
    let account_id = a.account_id;
    let out = state
        .db
        .read(move |c| {
            let v =
                store::vault_access(c, &account_id, &vault_id)?.ok_or_else(ApiError::not_found)?;
            if since > v.head_seq || (since > 0 && since < v.tombstones_purged_seq) {
                return Err(ApiError::cursor_expired());
            }
            let head = verify::stored_vault_head(c, &v)?;
            let (from_seq, from_id) = match page {
                Some((s, id)) if s >= since => (s, id.to_vec()),
                Some(_) => return Err(ApiError::bad_request()),
                None => (since, Vec::new()),
            };
            let mut st = c.prepare(
                "SELECT item_id, item_type, revision, vault_key_epoch, wrapped_item_key, overview,
                        details, changed_seq, deleted_at
                 FROM items
                 WHERE vault_id = ?1 AND changed_seq > ?2 AND (changed_seq, item_id) > (?3, ?4)
                   AND (?2 > 0 OR deleted_at IS NULL)
                 ORDER BY changed_seq, item_id LIMIT ?5",
            )?;
            let mut rows = st.query(params![
                &vault_id.as_bytes()[..],
                since,
                from_seq,
                from_id,
                i64::try_from(limits::ITEMS_PAGE + 1).unwrap_or(i64::MAX),
            ])?;
            let mut items = Vec::new();
            let mut deleted = Vec::new();
            let mut bytes = 0usize;
            let mut last: Option<(i64, ItemId)> = None;
            let mut more = false;
            while let Some(r) = rows.next()? {
                if items.len() + deleted.len() >= limits::ITEMS_PAGE || bytes >= ITEMS_PAGE_BYTES {
                    more = true;
                    break;
                }
                let item_id: ItemId = get_id(r, "item_id")?;
                let changed: i64 = r.get("changed_seq")?;
                let deleted_at: Option<i64> = r.get("deleted_at")?;
                if deleted_at.is_some() {
                    deleted.push(item_id);
                } else {
                    let wik: Vec<u8> = r
                        .get::<_, Option<Vec<u8>>>("wrapped_item_key")?
                        .unwrap_or_default();
                    let ov: Vec<u8> = r.get::<_, Option<Vec<u8>>>("overview")?.unwrap_or_default();
                    let de: Vec<u8> = r.get::<_, Option<Vec<u8>>>("details")?.unwrap_or_default();
                    bytes += wik.len() + ov.len() + de.len();
                    items.push(ItemRecordOut {
                        vault_id,
                        item_id,
                        item_type: u16::try_from(r.get::<_, i64>("item_type")?)
                            .map_err(|_| ApiError::internal())?,
                        revision: u64::try_from(r.get::<_, i64>("revision")?)
                            .map_err(|_| ApiError::internal())?,
                        vault_key_epoch: u32::try_from(r.get::<_, i64>("vault_key_epoch")?)
                            .map_err(|_| ApiError::internal())?,
                        wrapped_item_key: B64Bytes(wik),
                        overview: B64Bytes(ov),
                        details: B64Bytes(de),
                    });
                }
                last = Some((changed, item_id));
            }
            let mut out = json!({
                "head_seq": v.head_seq,
                "head": b64(&head.manifest),
                "items": items,
                "deleted": deleted,
            });
            if more && let Some((s, id)) = last {
                out["next_page"] = Value::String(encode_page(s, &id));
            }
            Ok(out)
        })
        .await?;
    Ok(ApiJson(out))
}

/// At most this many manifests per `manifests` page.
pub const MANIFESTS_PAGE: usize = 100;
/// Soft byte budget of one `manifests` page: a vault manifest lists every item (56 B each, ≤ 20 000
/// items, so up to ~1.1 MiB), so a page ends early once it passes this, after at least one manifest.
pub const MANIFESTS_PAGE_BYTES: usize = 16 << 20;

/// Manifest page cursor: the last served seq, `u64` BE, base64url.
fn encode_seq_cursor(seq: i64) -> String {
    b64(&seq.to_be_bytes())
}

fn decode_seq_cursor(s: &str) -> ApiResult<i64> {
    let v = decode_b64url_array::<8>(s).map_err(|_| ApiError::bad_request())?;
    let seq = i64::from_be_bytes(v);
    if seq < 0 {
        return Err(ApiError::bad_request());
    }
    Ok(seq)
}

/// `GET /v1/vaults/{vault_id}/manifests?after=&page=` (api.md §5.2, §8 row 34): the stored manifests
/// with `seq > after` up to the head, ascending, in pages of ≤ [`MANIFESTS_PAGE`] manifests and about
/// [`MANIFESTS_PAGE_BYTES`] (`next_page` while more follow; the client keeps the same `after` and
/// passes `page`). `410 cursor_expired` when the manifest at `after + 1` was pruned.
///
/// The read runs outside the write lock; afterwards a short write transaction records `after` (never a
/// page cursor) as this device's vault HWM (`device_vault_hwm`, the retention pin of crypto §5.6).
pub async fn vault_manifests(
    State(state): State<AppState>,
    a: Authed,
    ApiPath(VaultPath { vault_id }): ApiPath<VaultPath>,
    ApiQuery(q): ApiQuery<ManifestsQuery>,
) -> ApiResult<ApiJson<Value>> {
    let after = i64::try_from(q.after).map_err(|_| ApiError::bad_request())?;
    let page = q.page.as_deref().map(decode_seq_cursor).transpose()?;
    if page.is_some_and(|p| p < after) {
        return Err(ApiError::bad_request());
    }
    let (account_id, device_id) = (a.account_id, a.device_id);
    let now = state.now();
    let out = state
        .db
        .read(move |c| {
            let v =
                store::vault_access(c, &account_id, &vault_id)?.ok_or_else(ApiError::not_found)?;
            let from = page.unwrap_or(after);
            if from >= v.head_seq {
                return Ok(json!({ "manifests": [] }));
            }
            let mut st = c.prepare(
                "SELECT seq, manifest FROM vault_manifests
                 WHERE vault_id = ?1 AND seq > ?2 AND seq <= ?3 ORDER BY seq LIMIT ?4",
            )?;
            let mut rows = st.query(params![
                &vault_id.as_bytes()[..],
                from,
                v.head_seq,
                i64::try_from(MANIFESTS_PAGE + 1).unwrap_or(i64::MAX),
            ])?;
            let mut out = Vec::new();
            let mut bytes = 0usize;
            let mut last = from;
            let mut more = false;
            while let Some(r) = rows.next()? {
                if out.len() >= MANIFESTS_PAGE || bytes >= MANIFESTS_PAGE_BYTES {
                    more = true;
                    break;
                }
                let seq: i64 = r.get(0)?;
                // The chain must start at `from + 1` and have no hole: anything else was pruned
                // (possibly between this request's statements).
                if seq != last + 1 {
                    return Err(ApiError::cursor_expired());
                }
                let m: Vec<u8> = r.get(1)?;
                bytes += m.len();
                out.push(b64(&m));
                last = seq;
            }
            if out.is_empty() {
                return Err(ApiError::cursor_expired());
            }
            let mut j = json!({ "manifests": out });
            if more {
                j["next_page"] = Value::String(encode_seq_cursor(last));
            }
            Ok(j)
        })
        .await?;
    state
        .db
        .write(move |c| store::record_device_vault_hwm(c, &device_id, &vault_id, after, now))
        .await?;
    Ok(ApiJson(out))
}
