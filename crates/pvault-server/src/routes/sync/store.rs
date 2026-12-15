//! Queries for the sync feature's tables (data-model §5.2): `vaults`, `vault_grants`, `items`,
//! `vault_manifests`, `account_epoch_keys` (read), `device_vault_hwm`, and the item side of
//! `attachments`. Plain functions over `&Connection`, called inside the routes' transactions.

use std::collections::BTreeMap;

use pvault_core::encoding::{AccountId, AttachmentId, DeviceId, ItemId, VaultId};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::db::{get_array, get_id};
use crate::error::{ApiError, ApiResult};

/// `vault_grants.role`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultRole {
    /// Owner.
    Owner,
    /// Read and write.
    Write,
    /// Read only.
    Read,
}

impl VaultRole {
    /// Stored / API string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Write => "write",
            Self::Read => "read",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "owner" => Some(Self::Owner),
            "write" => Some(Self::Write),
            "read" => Some(Self::Read),
            _ => None,
        }
    }

    /// Whether the role may commit (api.md §5.3 step 1).
    pub const fn can_write(self) -> bool {
        matches!(self, Self::Owner | Self::Write)
    }
}

/// A vault as one member sees it.
#[derive(Debug, Clone)]
pub struct VaultAccess {
    /// Vault.
    pub vault_id: VaultId,
    /// The member's role.
    pub role: VaultRole,
    /// Current `vault_key_epoch` (`vaults`).
    pub vault_key_epoch: i64,
    /// Current head seq.
    pub head_seq: i64,
    /// Newest `changed_seq` among purged tombstones (deltas from below it are incomplete).
    pub tombstones_purged_seq: i64,
    /// The member's grant (1168 B).
    pub grant: Vec<u8>,
}

impl VaultAccess {
    /// `SHA-256(grant)`.
    pub fn grant_hash(&self) -> [u8; 32] {
        Sha256::digest(&self.grant).into()
    }
}

fn access_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(VaultAccess, String)> {
    Ok((
        VaultAccess {
            vault_id: get_id(r, "vault_id")?,
            role: VaultRole::Read,
            vault_key_epoch: r.get("vault_key_epoch")?,
            head_seq: r.get("head_seq")?,
            tombstones_purged_seq: r.get("tombstones_purged_seq")?,
            grant: r.get("grant")?,
        },
        r.get("role")?,
    ))
}

fn with_role((mut v, role): (VaultAccess, String)) -> ApiResult<VaultAccess> {
    v.role = VaultRole::parse(&role).ok_or_else(|| {
        tracing::error!("vault_grants.role unparsable");
        ApiError::internal()
    })?;
    Ok(v)
}

const ACCESS_SQL: &str = "SELECT v.vault_id, g.role, v.vault_key_epoch, v.head_seq, \
     v.tombstones_purged_seq, g.grant FROM vaults v JOIN vault_grants g ON g.vault_id = v.vault_id \
     WHERE g.account_id = ?1 AND v.deleted_at IS NULL";

/// The live vault `vault_id` if `account` is a member (deleted or foreign vaults are `None`: 404).
pub fn vault_access(
    conn: &Connection,
    account: &AccountId,
    vault_id: &VaultId,
) -> ApiResult<Option<VaultAccess>> {
    conn.query_row(
        &format!("{ACCESS_SQL} AND v.vault_id = ?2"),
        params![&account.as_bytes()[..], &vault_id.as_bytes()[..]],
        access_from_row,
    )
    .optional()?
    .map(with_role)
    .transpose()
}

/// Every live vault of `account`, by id.
pub fn live_vaults(
    conn: &Connection,
    account: &AccountId,
) -> ApiResult<BTreeMap<VaultId, VaultAccess>> {
    let mut st = conn.prepare(&format!("{ACCESS_SQL} ORDER BY v.vault_id"))?;
    let rows = st
        .query_map([&account.as_bytes()[..]], access_from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|r| with_role(r).map(|v| (v.vault_id, v)))
        .collect()
}

/// Whether a `vaults` row with this id exists at all (live or deleted): vault ids are never reused.
pub fn vault_id_used(conn: &Connection, vault_id: &VaultId) -> ApiResult<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM vaults WHERE vault_id = ?1)",
        [&vault_id.as_bytes()[..]],
        |r| r.get(0),
    )?)
}

/// One stored vault manifest.
#[derive(Debug, Clone)]
pub struct VaultManifestRow {
    /// Seq.
    pub seq: i64,
    /// `signer_epoch`.
    pub signer_epoch: i64,
    /// Full signed bytes.
    pub manifest: Vec<u8>,
    /// `SHA-256(manifest)`.
    pub hash: [u8; 32],
}

fn vm_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<VaultManifestRow> {
    Ok(VaultManifestRow {
        seq: r.get("seq")?,
        signer_epoch: r.get("signer_epoch")?,
        manifest: r.get("manifest")?,
        hash: get_array(r, "hash")?,
    })
}

/// The vault manifest at `seq`.
pub fn vault_manifest_at(
    conn: &Connection,
    vault_id: &VaultId,
    seq: i64,
) -> ApiResult<Option<VaultManifestRow>> {
    Ok(conn
        .query_row(
            "SELECT seq, signer_epoch, manifest, hash FROM vault_manifests WHERE vault_id = ?1 AND seq = ?2",
            params![&vault_id.as_bytes()[..], seq],
            vm_from_row,
        )
        .optional()?)
}

/// `(seq, hash)` of the vault manifest at `seq`, without the bytes.
pub fn vault_manifest_hash(
    conn: &Connection,
    vault_id: &VaultId,
    seq: i64,
) -> ApiResult<Option<[u8; 32]>> {
    Ok(conn
        .query_row(
            "SELECT hash FROM vault_manifests WHERE vault_id = ?1 AND seq = ?2",
            params![&vault_id.as_bytes()[..], seq],
            |r| get_array(r, "hash"),
        )
        .optional()?)
}

/// The lowest stored vault manifest seq (`None` if none is stored).
pub fn oldest_vault_manifest_seq(conn: &Connection, vault_id: &VaultId) -> ApiResult<Option<i64>> {
    Ok(conn.query_row(
        "SELECT MIN(seq) FROM vault_manifests WHERE vault_id = ?1",
        [&vault_id.as_bytes()[..]],
        |r| r.get(0),
    )?)
}

/// Inserts a verified vault manifest.
#[allow(clippy::too_many_arguments)]
pub fn insert_vault_manifest(
    conn: &Connection,
    vault_id: &VaultId,
    seq: i64,
    signer_epoch: i64,
    manifest: &[u8],
    hash: &[u8; 32],
    writer: &DeviceId,
    now: i64,
) -> ApiResult<()> {
    conn.execute(
        "INSERT INTO vault_manifests (vault_id, seq, signer_epoch, manifest, hash, writer_device_id, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            &vault_id.as_bytes()[..],
            seq,
            signer_epoch,
            manifest,
            &hash[..],
            &writer.as_bytes()[..],
            now
        ],
    )?;
    Ok(())
}

/// The `user_ed25519_pk` of every epoch of the account (`account_epoch_keys`).
pub fn epoch_keys(conn: &Connection, account: &AccountId) -> ApiResult<BTreeMap<u32, [u8; 32]>> {
    let mut st = conn.prepare(
        "SELECT user_key_epoch, user_ed25519_pk FROM account_epoch_keys WHERE account_id = ?1",
    )?;
    let rows = st
        .query_map([&account.as_bytes()[..]], |r| {
            Ok((r.get::<_, i64>(0)?, get_array::<32>(r, "user_ed25519_pk")?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(e, k)| {
            u32::try_from(e).map(|e| (e, k)).map_err(|_| {
                tracing::error!("account_epoch_keys epoch out of range");
                ApiError::internal()
            })
        })
        .collect()
}

/// State of one item id in a vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemState {
    /// Never used in this vault.
    Unknown,
    /// Live at this revision.
    Live(i64),
    /// Tombstoned (purged).
    Deleted,
}

/// The state of `item_id` in `vault_id`.
pub fn item_state(conn: &Connection, vault_id: &VaultId, item_id: &ItemId) -> ApiResult<ItemState> {
    let r: Option<(i64, Option<i64>)> = conn
        .query_row(
            "SELECT revision, deleted_at FROM items WHERE vault_id = ?1 AND item_id = ?2",
            params![&vault_id.as_bytes()[..], &item_id.as_bytes()[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(match r {
        None => ItemState::Unknown,
        Some((_, Some(_))) => ItemState::Deleted,
        Some((rev, None)) => ItemState::Live(rev),
    })
}

/// `(revision, record_hash)` of every live item of the vault.
pub fn live_item_hashes(
    conn: &Connection,
    vault_id: &VaultId,
) -> ApiResult<BTreeMap<ItemId, (u64, [u8; 32])>> {
    let mut st = conn.prepare(
        "SELECT item_id, revision, record_hash FROM items WHERE vault_id = ?1 AND deleted_at IS NULL",
    )?;
    let rows = st
        .query_map([&vault_id.as_bytes()[..]], |r| {
            Ok((
                get_id::<ItemId>(r, "item_id")?,
                r.get::<_, i64>("revision")?,
                get_array::<32>(r, "record_hash")?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows
        .into_iter()
        .map(|(id, rev, h)| (id, (u64::try_from(rev).unwrap_or(0), h)))
        .collect())
}

/// `vault_key_epoch` of every live item of the vault.
pub fn live_item_epochs(conn: &Connection, vault_id: &VaultId) -> ApiResult<BTreeMap<ItemId, i64>> {
    let mut st = conn.prepare(
        "SELECT item_id, vault_key_epoch FROM items WHERE vault_id = ?1 AND deleted_at IS NULL",
    )?;
    let rows = st
        .query_map([&vault_id.as_bytes()[..]], |r| {
            Ok((get_id::<ItemId>(r, "item_id")?, r.get::<_, i64>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows.into_iter().collect())
}

/// One record to write.
#[derive(Debug)]
pub struct ItemWrite<'a> {
    /// Item.
    pub item_id: ItemId,
    /// Type.
    pub item_type: u16,
    /// Revision.
    pub revision: u64,
    /// Vault key epoch.
    pub vault_key_epoch: u32,
    /// Wrapped item key (72 B).
    pub wrapped_item_key: &'a [u8],
    /// Overview part.
    pub overview: &'a [u8],
    /// Details part.
    pub details: &'a [u8],
    /// Recomputed `record_hash`.
    pub record_hash: [u8; 32],
}

/// Inserts or replaces a live item record (`changed_seq = seq`).
pub fn upsert_item(
    conn: &Connection,
    vault_id: &VaultId,
    w: &ItemWrite<'_>,
    seq: i64,
    device: &DeviceId,
    now: i64,
) -> ApiResult<()> {
    conn.execute(
        "INSERT INTO items (vault_id, item_id, item_type, revision, vault_key_epoch, wrapped_item_key,
                            overview, details, record_hash, changed_seq, created_at, updated_at,
                            updated_by_device, deleted_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11, ?12, NULL)
         ON CONFLICT (vault_id, item_id) DO UPDATE SET
             item_type = excluded.item_type, revision = excluded.revision,
             vault_key_epoch = excluded.vault_key_epoch, wrapped_item_key = excluded.wrapped_item_key,
             overview = excluded.overview, details = excluded.details, record_hash = excluded.record_hash,
             changed_seq = excluded.changed_seq, updated_at = excluded.updated_at,
             updated_by_device = excluded.updated_by_device",
        params![
            &vault_id.as_bytes()[..],
            &w.item_id.as_bytes()[..],
            w.item_type,
            i64::try_from(w.revision).map_err(|_| ApiError::bad_request())?,
            w.vault_key_epoch,
            w.wrapped_item_key,
            w.overview,
            w.details,
            &w.record_hash[..],
            seq,
            now,
            &device.as_bytes()[..],
        ],
    )?;
    Ok(())
}

/// Tombstones a live item: blobs cleared, `deleted_at = now`, `changed_seq = seq` (data-model §5.2).
pub fn tombstone_item(
    conn: &Connection,
    vault_id: &VaultId,
    item_id: &ItemId,
    seq: i64,
    device: &DeviceId,
    now: i64,
) -> ApiResult<()> {
    conn.execute(
        "UPDATE items SET wrapped_item_key = NULL, overview = NULL, details = NULL, record_hash = NULL,
                          deleted_at = ?3, changed_seq = ?4, updated_at = ?3, updated_by_device = ?5
         WHERE vault_id = ?1 AND item_id = ?2 AND deleted_at IS NULL",
        params![
            &vault_id.as_bytes()[..],
            &item_id.as_bytes()[..],
            now,
            seq,
            &device.as_bytes()[..]
        ],
    )?;
    Ok(())
}

/// Sets the vault's head (and `vault_key_epoch`).
pub fn set_vault_head(
    conn: &Connection,
    vault_id: &VaultId,
    head_seq: i64,
    vault_key_epoch: i64,
) -> ApiResult<()> {
    conn.execute(
        "UPDATE vaults SET head_seq = ?2, vault_key_epoch = ?3 WHERE vault_id = ?1",
        params![&vault_id.as_bytes()[..], head_seq, vault_key_epoch],
    )?;
    Ok(())
}

/// Creates a vault with its owner grant (head seq set by the caller's manifest).
pub fn insert_vault(
    conn: &Connection,
    vault_id: &VaultId,
    account: &AccountId,
    vault_key_epoch: i64,
    head_seq: i64,
    grant: &[u8],
    now: i64,
) -> ApiResult<()> {
    conn.execute(
        "INSERT INTO vaults (vault_id, created_by, created_at, deleted_at, vault_key_epoch, head_seq)
         VALUES (?1, ?2, ?3, NULL, ?4, ?5)",
        params![
            &vault_id.as_bytes()[..],
            &account.as_bytes()[..],
            now,
            vault_key_epoch,
            head_seq
        ],
    )?;
    conn.execute(
        "INSERT INTO vault_grants (vault_id, account_id, role, vault_key_epoch, grant, created_at)
         VALUES (?1, ?2, 'owner', ?3, ?4, ?5)",
        params![
            &vault_id.as_bytes()[..],
            &account.as_bytes()[..],
            vault_key_epoch,
            grant,
            now
        ],
    )?;
    Ok(())
}

/// Replaces `account`'s grant on a vault.
pub fn set_grant(
    conn: &Connection,
    vault_id: &VaultId,
    account: &AccountId,
    vault_key_epoch: i64,
    grant: &[u8],
) -> ApiResult<()> {
    conn.execute(
        "UPDATE vault_grants SET grant = ?3, vault_key_epoch = ?4 WHERE vault_id = ?1 AND account_id = ?2",
        params![
            &vault_id.as_bytes()[..],
            &account.as_bytes()[..],
            grant,
            vault_key_epoch
        ],
    )?;
    Ok(())
}

/// Deletes a vault: `deleted_at`, every live item tombstoned (blobs cleared), its attachments orphaned.
pub fn delete_vault(
    conn: &Connection,
    vault_id: &VaultId,
    device: &DeviceId,
    now: i64,
) -> ApiResult<()> {
    conn.execute(
        "UPDATE vaults SET deleted_at = ?2 WHERE vault_id = ?1 AND deleted_at IS NULL",
        params![&vault_id.as_bytes()[..], now],
    )?;
    conn.execute(
        "UPDATE items SET wrapped_item_key = NULL, overview = NULL, details = NULL, record_hash = NULL,
                          deleted_at = ?2, updated_at = ?2, updated_by_device = ?3
         WHERE vault_id = ?1 AND deleted_at IS NULL",
        params![&vault_id.as_bytes()[..], now, &device.as_bytes()[..]],
    )?;
    conn.execute(
        "UPDATE attachments SET state = 'orphan', orphaned_at = ?2
         WHERE vault_id = ?1 AND state IN ('complete', 'linked')",
        params![&vault_id.as_bytes()[..], now],
    )?;
    Ok(())
}

// --- attachments (the item side; uploads are the misc feature's) -----------------------------------

/// `(vault_id, item_id, state)` of an attachment.
pub fn attachment(
    conn: &Connection,
    id: &AttachmentId,
) -> ApiResult<Option<(VaultId, ItemId, String)>> {
    Ok(conn
        .query_row(
            "SELECT vault_id, item_id, state FROM attachments WHERE attachment_id = ?1",
            [&id.as_bytes()[..]],
            |r| Ok((get_id(r, "vault_id")?, get_id(r, "item_id")?, r.get(2)?)),
        )
        .optional()?)
}

/// After a put: the listed attachments become `linked`; the item's other `linked`/`complete` ones
/// become `orphan` (api.md §5.3 step 7).
pub fn relink_attachments(
    conn: &Connection,
    vault_id: &VaultId,
    item_id: &ItemId,
    keep: &[AttachmentId],
    now: i64,
) -> ApiResult<()> {
    for id in keep {
        conn.execute(
            "UPDATE attachments SET state = 'linked', linked_at = COALESCE(linked_at, ?2), orphaned_at = NULL
             WHERE attachment_id = ?1",
            params![&id.as_bytes()[..], now],
        )?;
    }
    let mut st = conn.prepare(
        "SELECT attachment_id FROM attachments
         WHERE vault_id = ?1 AND item_id = ?2 AND state = 'linked'",
    )?;
    let linked = st
        .query_map(
            params![&vault_id.as_bytes()[..], &item_id.as_bytes()[..]],
            |r| get_id::<AttachmentId>(r, "attachment_id"),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    for id in linked.iter().filter(|id| !keep.contains(id)) {
        orphan_attachment(conn, id, now)?;
    }
    Ok(())
}

/// Every `linked`/`complete` attachment of a deleted item becomes `orphan`.
pub fn orphan_item_attachments(
    conn: &Connection,
    vault_id: &VaultId,
    item_id: &ItemId,
    now: i64,
) -> ApiResult<()> {
    conn.execute(
        "UPDATE attachments SET state = 'orphan', orphaned_at = ?3
         WHERE vault_id = ?1 AND item_id = ?2 AND state IN ('complete', 'linked')",
        params![&vault_id.as_bytes()[..], &item_id.as_bytes()[..], now],
    )?;
    Ok(())
}

fn orphan_attachment(conn: &Connection, id: &AttachmentId, now: i64) -> ApiResult<()> {
    conn.execute(
        "UPDATE attachments SET state = 'orphan', orphaned_at = ?2 WHERE attachment_id = ?1",
        params![&id.as_bytes()[..], now],
    )?;
    Ok(())
}

// --- device vault HWMs (retention, crypto §5.6) -----------------------------------------------------

/// Records `after` as `device`'s vault HWM for `vault_id` (api.md §5.2 "Retention").
pub fn record_device_vault_hwm(
    conn: &Connection,
    device: &DeviceId,
    vault_id: &VaultId,
    after: i64,
    now: i64,
) -> ApiResult<()> {
    conn.execute(
        "INSERT INTO device_vault_hwm (device_id, vault_id, after_seq, seen_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (device_id, vault_id) DO UPDATE SET after_seq = excluded.after_seq, seen_at = excluded.seen_at",
        params![
            &device.as_bytes()[..],
            &vault_id.as_bytes()[..],
            after,
            now
        ],
    )?;
    Ok(())
}
