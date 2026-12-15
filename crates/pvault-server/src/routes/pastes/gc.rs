//! Paste GC (data-model §18.2), every 60 s and once before the server listens ([`startup`]):
//!
//! - with a finite `paste.max_lifetime` (install-policy option 30), complete pastes that never
//!   expire (made before the cap was set) get `expires_at = created_at + cap` (D90 addendum), the
//!   account's `paste_seq` bumped so clients see the new expiry; those already past it go at once;
//! - complete pastes with `expires_at ≤ now` → row and blob deleted, the account's `paste_seq` bumped
//!   (and its sockets nudged);
//! - `taken` rows 10 min after `taken_at` → row and blob deleted;
//! - `uploading` rows with no activity for 1 h → row and files deleted;
//! - files under `paste-blobs/` without a row, older than 24 h (left by a crash) → deleted, with the
//!   attachment store's sweep rules.
//!
//! Rows are deleted before their files.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::Path;

use pvault_core::encoding::AccountId;
use rusqlite::{Connection, params};

use super::handlers::TAKEN_BLOB_MS;
use super::store;
use crate::blobs::BlobStore;
use crate::db::{Db, get_array, get_id};
use crate::error::ApiResult;
use crate::routes::misc::attachments::stray_files;
use crate::state::AppState;

/// An `uploading` paste with no activity for this long is deleted (data-model §18.2: 1 h).
pub const STALE_UPLOAD_MS: i64 = 3_600_000;

/// What one pass removed.
#[derive(Debug, Default)]
pub struct GcRows {
    /// Every deleted paste id (their files go next).
    pub ids: Vec<[u8; 16]>,
    /// Accounts whose list changed (expiry), with their new `paste_seq`.
    pub bumped: BTreeMap<AccountId, u64>,
}

/// The row part of a pass, in one transaction. `cap_ms`: the install policy's
/// `paste.max_lifetime` in ms (`None` = `never`).
pub fn gc_rows(c: &Connection, now: i64, cap_ms: Option<i64>) -> ApiResult<GcRows> {
    let mut out = GcRows::default();
    // D90 addendum: a paste kept "forever" before a finite cap was set expires at created + cap.
    let capped: HashSet<AccountId> = match cap_ms {
        None => HashSet::new(),
        Some(cap) => {
            let mut st = c.prepare(
                "UPDATE pastes SET expires_at = created_at + ?1
                 WHERE state = 'complete' AND expires_at IS NULL AND created_at IS NOT NULL
                 RETURNING account_id",
            )?;
            st.query_map([cap], |r| get_id::<AccountId>(r, "account_id"))?
                .collect::<Result<_, _>>()?
        }
    };
    let expired: Vec<([u8; 16], AccountId)> = {
        let mut st = c.prepare(
            "DELETE FROM pastes WHERE state = 'complete' AND expires_at IS NOT NULL
                 AND expires_at <= ?1
             RETURNING paste_id, account_id",
        )?;
        st.query_map([now], |r| {
            Ok((
                get_array::<16>(r, "paste_id")?,
                get_id::<AccountId>(r, "account_id")?,
            ))
        })?
        .collect::<Result<_, _>>()?
    };
    let mut accounts: HashSet<AccountId> = expired.iter().map(|(_, a)| *a).collect();
    accounts.extend(capped);
    for a in accounts {
        out.bumped.insert(a, store::bump_seq(c, &a)?);
    }
    out.ids.extend(expired.into_iter().map(|(id, _)| id));
    let mut st = c.prepare(
        "DELETE FROM pastes WHERE (state = 'taken' AND taken_at <= ?1)
             OR (state = 'uploading' AND updated_at < ?2)
         RETURNING paste_id",
    )?;
    let more = st
        .query_map(params![now - TAKEN_BLOB_MS, now - STALE_UPLOAD_MS], |r| {
            get_array::<16>(r, "paste_id")
        })?
        .collect::<Result<Vec<_>, _>>()?;
    out.ids.extend(more);
    Ok(out)
}

fn known_ids(c: &Connection) -> ApiResult<HashSet<[u8; 16]>> {
    let mut st = c.prepare("SELECT paste_id FROM pastes")?;
    let ids = st
        .query_map([], |r| get_array::<16>(r, "paste_id"))?
        .collect::<Result<HashSet<_>, _>>()?;
    Ok(ids)
}

/// Removes one file, logging (path and error kind only) and skipping a failure.
fn remove_logged(path: &Path) -> bool {
    match std::fs::remove_file(path) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => {
            tracing::warn!(path = %path.display(), kind = ?e.kind(), "paste file not removed");
            false
        }
    }
}

/// The file part of a pass: the deleted pastes' files, then, with `known` (every id that still has a
/// row), the stray sweep. Every failure is logged and skipped (the next pass retries strays); never
/// fatal. Returns the files removed.
pub fn remove_files(
    blobs: &BlobStore,
    ids: &[[u8; 16]],
    known: Option<&HashSet<[u8; 16]>>,
) -> usize {
    let mut removed = 0;
    for id in ids {
        for p in [blobs.part_path(id), blobs.final_path(id)] {
            removed += usize::from(remove_logged(&p));
        }
    }
    let Some(known) = known else {
        return removed;
    };
    match stray_files(blobs, &|id| known.contains(id)) {
        Ok(strays) => {
            for p in strays {
                removed += usize::from(remove_logged(&p));
            }
        }
        Err(e) => tracing::warn!(kind = ?e.kind(), "paste stray-file sweep failed"),
    }
    removed
}

fn cap_ms(cap_s: Option<i64>) -> Option<i64> {
    cap_s.map(|s| s.saturating_mul(1000))
}

/// One GC run (the job body; tests call it directly).
pub async fn gc(state: AppState) {
    let now = state.now();
    let cap_ms = cap_ms(state.config.policy.paste_max_lifetime_s);
    let rows = match state.db.write(move |c| gc_rows(c, now, cap_ms)).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(code = e.code, "paste GC failed");
            return;
        }
    };
    for (account, seq) in &rows.bumped {
        state.paste_hub.paste(account, *seq);
    }
    let known = match state.db.read(known_ids).await {
        Ok(k) => k,
        Err(e) => {
            tracing::warn!(code = e.code, "paste GC failed");
            return;
        }
    };
    let blobs = state.paste_blobs.clone();
    let res =
        tokio::task::spawn_blocking(move || remove_files(&blobs, &rows.ids, Some(&known))).await;
    match res {
        Ok(n) if n > 0 => tracing::info!(removed = n, "paste GC"),
        Ok(_) => {}
        Err(_) => tracing::warn!("paste GC task failed"),
    }
}

/// The same pass, synchronously, before the server accepts a request (`main.rs` start-up hooks):
/// after `deploy/restore.sh` puts back an older database, pastes that expired since the backup are
/// deleted before anything can serve them (data-model §18.4).
/// `cap_s`: the install policy's `paste.max_lifetime` in seconds (`None` = `never`).
pub fn startup(db: &Db, blobs: &BlobStore, now: i64, cap_s: Option<i64>) -> ApiResult<usize> {
    let cap_ms = cap_ms(cap_s);
    let rows = db.blocking(|c| crate::db::run_tx(c, |c| gc_rows(c, now, cap_ms), false))?;
    let known = db.blocking(|c| known_ids(c))?;
    // File failures are logged and skipped: they never stop the server starting.
    Ok(remove_files(blobs, &rows.ids, Some(&known)))
}
