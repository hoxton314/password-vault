//! One vault's part of a write (api.md §5.3 steps 2–8), shared by `vaults/{id}/commit`, the vault
//! creates of `account/commit` and the per-vault commits of `account/rotate-keys`. [`prepare`] runs
//! every check and returns a plan; [`apply`] writes it. Both run inside the caller's transaction.

use std::collections::{BTreeMap, BTreeSet};

use pvault_core::encoding::{AccountId, DeviceId, ItemId, VaultId};
use pvault_core::manifest::{ChainPoint, ItemRecordRef, VaultManifest, VerifierState, record_hash};
use rusqlite::Connection;
use serde_json::json;

use super::store::{self, ItemState, ItemWrite, VaultAccess, VaultManifestRow};
use super::verify::{self, require};
use super::wire::PutIn;
use crate::error::{ApiError, ApiResult};
use crate::http::limits;

/// `item_type` of `vault_settings` (data-model §2.1): every new vault's first commit carries one.
pub const VAULT_SETTINGS_TYPE: u16 = 0x0101;

/// The vault being written.
pub enum Base<'a> {
    /// An existing live vault and its stored head.
    Existing {
        /// The caller's access row.
        access: &'a VaultAccess,
        /// The stored head manifest.
        head: &'a VaultManifestRow,
        /// The `base_seq` the client built on.
        base_seq: u64,
    },
    /// A vault created in this request (seq 1).
    New,
}

/// Which `vault_key_epoch` the new manifest may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochRule {
    /// The vault's current epoch (ordinary commits).
    Current,
    /// The current epoch or the next one (rotation; the next one needs every item re-wrapped).
    CurrentOrNext,
    /// Any epoch ≥ 1 (a new vault).
    Any,
}

/// A checked vault write.
pub struct Plan {
    /// Vault.
    pub vault_id: VaultId,
    /// The verified new head.
    pub manifest: VaultManifest,
    /// The puts, with their recomputed `record_hash`.
    pub puts: Vec<(PutIn, [u8; 32])>,
    /// The deletes.
    pub deletes: Vec<ItemId>,
}

impl Plan {
    /// The new head seq.
    pub fn seq(&self) -> i64 {
        i64::try_from(self.manifest.body().seq).unwrap_or(i64::MAX)
    }

    /// The new head as a chain point.
    pub fn point(&self) -> ChainPoint {
        self.manifest.point()
    }

    /// The new `vault_key_epoch`.
    pub fn vault_key_epoch(&self) -> u32 {
        self.manifest.body().vault_key_epoch
    }
}

fn too_large(reason: &'static str) -> ApiError {
    ApiError::too_large().with_details(json!({ "reason": reason }))
}

fn bad(reason: &'static str) -> ApiError {
    ApiError::bad_request().with_details(json!({ "reason": reason }))
}

/// Checks one vault write, in the order of api.md §5.3: `base_seq` (409 `manifest_conflict`), the
/// manifest (422), each put (409 `item_deleted` / `item_conflict`, 413 sizes), each delete, the item
/// list, the attachments.
#[allow(clippy::too_many_arguments)]
pub fn prepare(
    conn: &Connection,
    state: &VerifierState,
    vault_id: &VaultId,
    base: Base<'_>,
    manifest_bytes: &[u8],
    puts: Vec<PutIn>,
    deletes: Vec<ItemId>,
    epochs: EpochRule,
    max_puts: usize,
    now: i64,
) -> ApiResult<Plan> {
    // Step 2: compare-and-swap on the stored head.
    let stored = match &base {
        Base::Existing { head, base_seq, .. } => {
            if i64::try_from(*base_seq) != Ok(head.seq) {
                return Err(ApiError::manifest_conflict(head.seq)
                    .with_details(json!({ "head_seq": head.seq, "vault_id": vault_id })));
            }
            Some(*head)
        }
        Base::New => None,
    };
    if puts.len() > max_puts {
        return Err(too_large("puts"));
    }
    if deletes.len() as u64 > limits::ITEMS_PER_VAULT {
        return Err(too_large("deletes"));
    }
    let mut seen = BTreeSet::new();
    for p in &puts {
        if !seen.insert(p.record.item_id) {
            return Err(bad("duplicate_item"));
        }
    }
    for d in &deletes {
        if !seen.insert(*d) {
            return Err(bad("duplicate_item"));
        }
    }

    // Step 3: the manifest (core), and its vault key epoch.
    let manifest = verify::verify_vault_next(state, vault_id, stored, manifest_bytes, now)?;
    let new_epoch = manifest.body().vault_key_epoch;
    let current_epoch = match &base {
        Base::Existing { access, .. } => Some(access.vault_key_epoch),
        Base::New => None,
    };
    match (epochs, current_epoch) {
        (EpochRule::Any, _) | (_, None) => {}
        (EpochRule::Current, Some(c)) => require(i64::from(new_epoch) == c, "vault_key_epoch")?,
        (EpochRule::CurrentOrNext, Some(c)) => require(
            i64::from(new_epoch) == c || i64::from(new_epoch) == c + 1,
            "vault_key_epoch",
        )?,
    }

    // Step 4: each put.
    let mut deleted = Vec::new();
    let mut conflicts = Vec::new();
    let mut hashed = Vec::with_capacity(puts.len());
    for p in puts {
        let r = &p.record;
        if r.vault_id != *vault_id {
            return Err(bad("record_vault"));
        }
        require(r.vault_key_epoch == new_epoch, "record_vault_key_epoch")?;
        if r.overview.0.len() > limits::OVERVIEW_MAX || r.details.0.len() > limits::DETAILS_MAX {
            return Err(too_large("part"));
        }
        if r.revision == 0 {
            return Err(bad("revision"));
        }
        let state = match stored {
            Some(_) => store::item_state(conn, vault_id, &r.item_id)?,
            None => ItemState::Unknown,
        };
        match state {
            ItemState::Deleted => deleted.push(r.item_id),
            ItemState::Unknown if r.revision != 1 => conflicts.push((r.item_id, 0)),
            ItemState::Live(rev) if i64::try_from(r.revision) != Ok(rev.saturating_add(1)) => {
                conflicts.push((r.item_id, rev));
            }
            _ => {}
        }
        let h = record_hash(&ItemRecordRef {
            vault_id: r.vault_id,
            item_id: r.item_id,
            item_type: r.item_type,
            revision: r.revision,
            vault_key_epoch: r.vault_key_epoch,
            wrapped_item_key: &r.wrapped_item_key.0,
            overview: &r.overview.0,
            details: &r.details.0,
        })
        .map_err(|_| too_large("part"))?;
        hashed.push((p, h));
    }
    if !deleted.is_empty() {
        return Err(
            ApiError::conflict("item_deleted", "Item was deleted on the server.")
                .with_details(json!({ "items": deleted })),
        );
    }
    if !conflicts.is_empty() {
        let items: Vec<_> = conflicts
            .iter()
            .map(|(id, rev)| json!({ "item_id": id, "server_revision": rev }))
            .collect();
        return Err(
            ApiError::conflict("item_conflict", "Item changed on the server.")
                .with_details(json!({ "items": items })),
        );
    }

    // Step 5: each delete is a live item.
    for d in &deletes {
        match stored.map_or(Ok(ItemState::Unknown), |_| {
            store::item_state(conn, vault_id, d)
        })? {
            ItemState::Live(_) => {}
            ItemState::Deleted => {
                return Err(
                    ApiError::conflict("item_deleted", "Item was deleted on the server.")
                        .with_details(json!({ "items": [d] })),
                );
            }
            ItemState::Unknown => {
                return Err(ApiError::not_found().with_details(json!({ "item_id": d })));
            }
        }
    }

    // Step 6: the manifest lists (live − deletes) ∪ puts, at the resulting revisions and hashes.
    let mut expected: BTreeMap<ItemId, (u64, [u8; 32])> = match stored {
        Some(_) => store::live_item_hashes(conn, vault_id)?,
        None => BTreeMap::new(),
    };
    let untouched_epoch_check = current_epoch.is_some_and(|c| c != i64::from(new_epoch));
    for d in &deletes {
        expected.remove(d);
    }
    for (p, h) in &hashed {
        expected.insert(p.record.item_id, (p.record.revision, *h));
    }
    if expected.len() as u64 > limits::ITEMS_PER_VAULT {
        return Err(too_large("items_per_vault"));
    }
    let listed: BTreeMap<ItemId, (u64, [u8; 32])> = manifest
        .body()
        .items
        .iter()
        .map(|i| (i.item_id, (i.revision, i.record_hash)))
        .collect();
    require(listed == expected, "item_list")?;
    if untouched_epoch_check {
        // A vault-key rotation re-wraps every item (crypto §9): nothing may stay on the old epoch.
        let put_ids: BTreeSet<ItemId> = hashed.iter().map(|(p, _)| p.record.item_id).collect();
        let epochs = store::live_item_epochs(conn, vault_id)?;
        let stale = epochs.iter().any(|(id, e)| {
            *e != i64::from(new_epoch) && !put_ids.contains(id) && !deletes.contains(id)
        });
        require(!stale, "items_not_rewrapped")?;
    }
    if matches!(base, Base::New) {
        let settings = hashed
            .iter()
            .filter(|(p, _)| p.record.item_type == VAULT_SETTINGS_TYPE)
            .count();
        require(settings == 1, "vault_settings")?;
    }

    // Step 7: attachments. Absent `attachment_ids` = unchanged (nothing to check). An `orphan` of
    // this same item may be listed again while the GC grace keeps its blob (a client that sent `[]`
    // by mistake can undo it).
    for (p, _) in &hashed {
        let mut ids = BTreeSet::new();
        for a in p.attachment_ids.iter() {
            if !ids.insert(*a) {
                return Err(bad("duplicate_attachment"));
            }
            let ok = store::attachment(conn, a)?.is_some_and(|(v, i, st)| {
                v == *vault_id
                    && i == p.record.item_id
                    && (st == "complete" || st == "linked" || st == "orphan")
            });
            if !ok {
                return Err(bad("attachment"));
            }
        }
    }

    Ok(Plan {
        vault_id: *vault_id,
        manifest,
        puts: hashed,
        deletes,
    })
}

/// Writes a checked plan (step 8): for a new vault the `vaults` + owner grant rows first, then the
/// manifest, item rows (`changed_seq = seq`), tombstones, attachment states and the head.
pub fn apply(
    conn: &Connection,
    plan: &Plan,
    create: Option<(&AccountId, &[u8])>,
    device: &DeviceId,
    now: i64,
) -> ApiResult<()> {
    let seq = plan.seq();
    let epoch = i64::from(plan.vault_key_epoch());
    if let Some((account, grant)) = create {
        store::insert_vault(conn, &plan.vault_id, account, epoch, seq, grant, now)?;
    }
    store::insert_vault_manifest(
        conn,
        &plan.vault_id,
        seq,
        i64::from(plan.manifest.body().signer_epoch),
        plan.manifest.bytes(),
        plan.manifest.hash(),
        device,
        now,
    )?;
    for (p, h) in &plan.puts {
        let r = &p.record;
        store::upsert_item(
            conn,
            &plan.vault_id,
            &ItemWrite {
                item_id: r.item_id,
                item_type: r.item_type,
                revision: r.revision,
                vault_key_epoch: r.vault_key_epoch,
                wrapped_item_key: &r.wrapped_item_key.0,
                overview: &r.overview.0,
                details: &r.details.0,
                record_hash: *h,
            },
            seq,
            device,
            now,
        )?;
        if let Some(keep) = p.attachment_ids.listed() {
            store::relink_attachments(conn, &plan.vault_id, &r.item_id, keep, now)?;
        }
    }
    for d in &plan.deletes {
        store::tombstone_item(conn, &plan.vault_id, d, seq, device, now)?;
        store::orphan_item_attachments(conn, &plan.vault_id, d, now)?;
    }
    store::set_vault_head(conn, &plan.vault_id, seq, epoch)?;
    Ok(())
}
