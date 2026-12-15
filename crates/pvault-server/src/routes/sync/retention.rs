//! The daily retention job (data-model §5.2 "Retention", api.md §5.2, §5.4, crypto §5.6).
//!
//! - **Vault manifests** are deleted only below the lowest of three bounds:
//!   1. the **anchor a fresh device gets**, for every account with a grant on the vault (crypto
//!      §5.6/§5.7: a device with no vault HWM, i.e. every freshly enrolled, recovered or re-enrolled
//!      device, verifies the whole account chain and then the vault from that anchor): the vault's
//!      checkpoint in the current account head, and, if the account chain holds a kind 0x02 restore
//!      listing the vault, the **latest restore's checkpoint** too (the core makes that checkpoint the
//!      vault HWM with no last-verified time, so a fresh device can't re-anchor past it and needs the
//!      chain from there). A live vault that some granted account's head doesn't list, or has no
//!      checkpoint for, is **not pruned at all**;
//!   2. the oldest `device_vault_hwm.after_seq` over non-revoked devices seen within the last
//!      [`PIN_WINDOW_MS`] (190 days, a margin over the device's own 180-day window, crypto §5.6), where
//!      "seen" is the later of the row's `seen_at` (its last `manifests?after=` call) and the device's
//!      `last_seen_at` (any authenticated request), so a device that syncs without reading manifests
//!      still pins its last recorded HWM;
//!   3. the last [`KEEP_LAST_MANIFESTS`] (the head and the 49 before it).
//!
//!   A deleted vault has no readers: only bounds 2 and 3 apply. Account manifests are never pruned.
//! - **Tombstones**: kept 180 days, then deleted; `vaults.tombstones_purged_seq` remembers the newest
//!   purged `changed_seq`, so a delta from below it answers `410 cursor_expired`.
//! - A `device_vault_hwm` row is dropped once it pins nothing: its device is revoked or gone, or
//!   neither the row nor the device was seen within [`PIN_WINDOW_MS`].

use std::collections::BTreeMap;

use pvault_core::encoding::{AccountId, VaultId};
use pvault_core::manifest::AccountManifest;
use rusqlite::{Connection, OptionalExtension, params};

use crate::db::{get_id, manifests};
use crate::error::{ApiError, ApiResult};

/// 180 days (crypto §5.6 `VAULT_RETENTION_MS`; tombstones, api.md §5.4).
pub const RETENTION_MS: i64 = 180 * 24 * 3600 * 1000;
/// 190 days: how long an unseen device's vault HWM still pins manifests. Ten days more than the
/// device's own 180-day re-anchor window (crypto §5.6), so a device inside its window by its own clock
/// never meets a `410` that an honest server could have avoided.
pub const PIN_WINDOW_MS: i64 = 190 * 24 * 3600 * 1000;
/// Vault manifests always kept, counting the head.
pub const KEEP_LAST_MANIFESTS: i64 = 50;

/// What one run removed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RetentionReport {
    /// Vault manifests deleted.
    pub manifests: usize,
    /// Tombstones deleted.
    pub tombstones: usize,
    /// Live vaults left unpruned because a granted account's head has no checkpoint for them.
    pub no_checkpoint: usize,
}

/// Per account: the decoded head and the decoded latest kind 0x02 manifest (if any).
type HeadCache = BTreeMap<AccountId, (Option<AccountManifest>, Option<AccountManifest>)>;

fn decode_stored(bytes: &[u8]) -> ApiResult<AccountManifest> {
    AccountManifest::decode(bytes).map_err(|_| {
        tracing::error!("stored account manifest does not decode");
        ApiError::internal()
    })
}

fn latest_restore(conn: &Connection, account: &AccountId) -> ApiResult<Option<AccountManifest>> {
    let bytes: Option<Vec<u8>> = conn
        .query_row(
            "SELECT manifest FROM account_manifests WHERE account_id = ?1 AND kind = 2
             ORDER BY seq DESC LIMIT 1",
            [&account.as_bytes()[..]],
            |r| r.get(0),
        )
        .optional()?;
    bytes.as_deref().map(decode_stored).transpose()
}

/// The lowest fresh-device anchor of `vault_id` over every account with a grant on it (see the module
/// docs, bound 1), or `None` if any of those heads doesn't list the vault or has no checkpoint for it
/// (then a fresh device needs the chain from seq 1). `heads` caches decoded manifests within one run.
fn checkpoint_floor(
    conn: &Connection,
    vault_id: &VaultId,
    heads: &mut HeadCache,
) -> ApiResult<Option<i64>> {
    let accounts: Vec<AccountId> = {
        let mut st = conn.prepare("SELECT account_id FROM vault_grants WHERE vault_id = ?1")?;
        st.query_map([&vault_id.as_bytes()[..]], |r| get_id(r, "account_id"))?
            .collect::<Result<_, _>>()?
    };
    let mut floor: Option<i64> = None;
    for account in accounts {
        let (head, restore) = match heads.entry(account) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => {
                let head = manifests::account_head(conn, &account)?
                    .map(|row| decode_stored(&row.manifest))
                    .transpose()?;
                let restore = latest_restore(conn, &account)?;
                e.insert((head, restore))
            }
        };
        let checkpoint = |m: &Option<AccountManifest>| {
            m.as_ref()
                .and_then(|m| m.body().vault(vault_id))
                .and_then(|e| e.checkpoint)
                .filter(|c| c.seq > 0)
        };
        let Some(cp) = checkpoint(head) else {
            return Ok(None);
        };
        let mut seq = cp.seq;
        if let Some(r) = checkpoint(restore) {
            seq = seq.min(r.seq);
        }
        let seq = i64::try_from(seq).map_err(|_| ApiError::internal())?;
        floor = Some(floor.map_or(seq, |f| f.min(seq)));
    }
    Ok(floor)
}

/// One retention pass at `now` (run inside a transaction).
pub fn run(conn: &Connection, now: i64) -> ApiResult<RetentionReport> {
    let cutoff = now.saturating_sub(RETENTION_MS);
    let pin_cutoff = now.saturating_sub(PIN_WINDOW_MS);
    let mut report = RetentionReport::default();
    let vaults: Vec<(VaultId, i64, bool)> = {
        let mut st =
            conn.prepare("SELECT vault_id, head_seq, deleted_at IS NOT NULL FROM vaults")?;
        st.query_map([], |r| Ok((get_id(r, "vault_id")?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<_, _>>()?
    };
    let mut heads = HeadCache::new();
    for (vault_id, head_seq, deleted) in &vaults {
        let vid = &vault_id.as_bytes()[..];
        let pinned: Option<i64> = conn.query_row(
            "SELECT MIN(h.after_seq) FROM device_vault_hwm h JOIN devices d ON d.device_id = h.device_id
             WHERE h.vault_id = ?1 AND d.revoked_at IS NULL
               AND MAX(h.seen_at, COALESCE(d.last_seen_at, 0)) >= ?2",
            params![vid, pin_cutoff],
            |r| r.get(0),
        )?;
        let keep_from = head_seq.saturating_sub(KEEP_LAST_MANIFESTS - 1);
        let mut bound = pinned.map_or(keep_from, |p| p.min(keep_from));
        let prune = *deleted || {
            match checkpoint_floor(conn, vault_id, &mut heads)? {
                Some(cp) => {
                    bound = bound.min(cp);
                    true
                }
                None => {
                    report.no_checkpoint += 1;
                    false
                }
            }
        };
        if prune {
            report.manifests += conn.execute(
                "DELETE FROM vault_manifests WHERE vault_id = ?1 AND seq < ?2",
                params![vid, bound],
            )?;
        }

        let purged: Option<i64> = conn.query_row(
            "SELECT MAX(changed_seq) FROM items WHERE vault_id = ?1 AND deleted_at IS NOT NULL
               AND deleted_at < ?2",
            params![vid, cutoff],
            |r| r.get(0),
        )?;
        if let Some(p) = purged {
            report.tombstones += conn.execute(
                "DELETE FROM items WHERE vault_id = ?1 AND deleted_at IS NOT NULL AND deleted_at < ?2",
                params![vid, cutoff],
            )?;
            conn.execute(
                "UPDATE vaults SET tombstones_purged_seq = MAX(tombstones_purged_seq, ?2) WHERE vault_id = ?1",
                params![vid, p],
            )?;
        }
    }
    conn.execute(
        "DELETE FROM device_vault_hwm WHERE NOT EXISTS (
             SELECT 1 FROM devices d WHERE d.device_id = device_vault_hwm.device_id
               AND d.revoked_at IS NULL
               AND MAX(device_vault_hwm.seen_at, COALESCE(d.last_seen_at, 0)) >= ?1)",
        [pin_cutoff],
    )?;
    Ok(report)
}
