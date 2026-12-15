//! `account_manifests` (data-model §5.2): the shared part (insert, head, chain after a seq) that sign-up,
//! sync, recovery and the `device_revoked` chain (api.md §4.12) all need. Vault manifests are the sync
//! feature's.

use pvault_core::encoding::{AccountId, DeviceId};
use rusqlite::{Connection, OptionalExtension, params};

use super::get_array;
use crate::error::ApiResult;

/// One stored account manifest.
#[derive(Debug, Clone)]
pub struct AccountManifestRow {
    /// `seq`.
    pub seq: i64,
    /// Kind byte (0x00, 0x01, 0x02).
    pub kind: u8,
    /// `user_key_epoch`.
    pub user_key_epoch: i64,
    /// Full signed bytes.
    pub manifest: Vec<u8>,
    /// SHA-256 of `manifest`.
    pub hash: [u8; 32],
}

/// Inserts a manifest (the caller has verified it with the core).
#[allow(clippy::too_many_arguments)]
pub fn insert_account_manifest(
    conn: &Connection,
    account_id: &AccountId,
    seq: i64,
    kind: u8,
    user_key_epoch: i64,
    manifest: &[u8],
    hash: &[u8; 32],
    writer_device_id: &DeviceId,
    now: i64,
) -> ApiResult<()> {
    conn.execute(
        "INSERT INTO account_manifests (account_id, seq, kind, user_key_epoch, manifest, hash, writer_device_id, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            &account_id.as_bytes()[..],
            seq,
            kind,
            user_key_epoch,
            manifest,
            &hash[..],
            &writer_device_id.as_bytes()[..],
            now
        ],
    )?;
    Ok(())
}

fn from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AccountManifestRow> {
    Ok(AccountManifestRow {
        seq: r.get("seq")?,
        kind: r.get("kind")?,
        user_key_epoch: r.get("user_key_epoch")?,
        manifest: r.get("manifest")?,
        hash: get_array(r, "hash")?,
    })
}

/// The head (highest seq).
pub fn account_head(
    conn: &Connection,
    account_id: &AccountId,
) -> ApiResult<Option<AccountManifestRow>> {
    Ok(conn
        .query_row(
            "SELECT seq, kind, user_key_epoch, manifest, hash FROM account_manifests
             WHERE account_id = ?1 ORDER BY seq DESC LIMIT 1",
            [&account_id.as_bytes()[..]],
            from_row,
        )
        .optional()?)
}

/// The manifest at `seq`.
pub fn account_at(
    conn: &Connection,
    account_id: &AccountId,
    seq: i64,
) -> ApiResult<Option<AccountManifestRow>> {
    Ok(conn
        .query_row(
            "SELECT seq, kind, user_key_epoch, manifest, hash FROM account_manifests
             WHERE account_id = ?1 AND seq = ?2",
            params![&account_id.as_bytes()[..], seq],
            from_row,
        )
        .optional()?)
}

/// Every manifest with `seq > after`, ascending.
pub fn account_chain_after(
    conn: &Connection,
    account_id: &AccountId,
    after: i64,
) -> ApiResult<Vec<AccountManifestRow>> {
    let mut st = conn.prepare(
        "SELECT seq, kind, user_key_epoch, manifest, hash FROM account_manifests
         WHERE account_id = ?1 AND seq > ?2 ORDER BY seq",
    )?;
    let rows = st
        .query_map(params![&account_id.as_bytes()[..], after], from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}
