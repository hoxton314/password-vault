//! The rows of one account, from the server's database (data-model §5.2). Read-only, from memory.

use pvault_core::client::{Record, RescueSnapshot, RescueVault};
use pvault_core::encoding::{AccountId, ItemId, VaultId};
use pvault_core::kdf::normalize_username;
use rusqlite::config::DbConfig;
use rusqlite::{Connection, Row, params};

use crate::{Backup, RescueError, Result};

/// The tables read. Each must be a table: a view could run anything when it is read.
const TABLES: [&str; 6] = [
    "accounts",
    "account_manifests",
    "vaults",
    "vault_grants",
    "vault_manifests",
    "items",
];

/// Offsets of the file format's write and read version: 2 = WAL, which SQLite refuses for a database
/// in memory; 1 is the same content with a rollback journal (sqlite3_deserialize's documentation).
const JOURNAL_VERSION: [usize; 2] = [18, 19];

impl Backup {
    fn open(&self) -> Result<Connection> {
        let mut db = self.db.clone();
        for at in JOURNAL_VERSION {
            if let Some(b) = db.get_mut(at) {
                *b = 1;
            }
        }
        let mut c = Connection::open_in_memory()?;
        c.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        c.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
        c.deserialize_read_exact("main", db.as_slice(), db.len(), true)?;
        for t in TABLES {
            let n: i64 = c.query_row(
                "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name = ?1",
                [t],
                |r| r.get(0),
            )?;
            if n != 1 {
                return Err(RescueError::NotABackup("a table is missing"));
            }
        }
        Ok(c)
    }

    /// The account names in the copy.
    pub fn accounts(&self) -> Result<Vec<String>> {
        let c = self.open()?;
        let mut st = c.prepare("SELECT username FROM accounts ORDER BY username")?;
        let names = st.query_map([], |r| r.get(0))?.collect::<Result2<_>>()?;
        Ok(names)
    }

    /// Everything the copy has of the account `username`, unverified.
    pub fn snapshot(&self, username: &str) -> Result<RescueSnapshot> {
        let c = self.open()?;
        let name = normalize_username(username);
        let mut s = c
            .query_row(
                "SELECT account_id, username, kdf_params, user_key_epoch, recovery_gen, bundle_kek,
                        bundle_recovery
                 FROM accounts WHERE username = ?1",
                [&name],
                |r| {
                    Ok(RescueSnapshot {
                        account_id: AccountId::from_bytes(r.get("account_id")?),
                        username: r.get("username")?,
                        kdf_params: r.get("kdf_params")?,
                        user_key_epoch: r.get("user_key_epoch")?,
                        recovery_gen: r.get("recovery_gen")?,
                        bundle_kek: r.get("bundle_kek")?,
                        bundle_recovery: r.get("bundle_recovery")?,
                        manifests: Vec::new(),
                        vaults: Vec::new(),
                    })
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => RescueError::NoAccount(username.into()),
                e => e.into(),
            })?;
        let id = *s.account_id.as_bytes();
        s.manifests = blobs(
            &c,
            "SELECT manifest FROM account_manifests WHERE account_id = ?1 ORDER BY seq",
            &id,
        )?;
        let mut st = c.prepare(
            "SELECT g.vault_id, g.role, g.\"grant\" FROM vault_grants g
             JOIN vaults v ON v.vault_id = g.vault_id
             WHERE g.account_id = ?1 AND v.deleted_at IS NULL ORDER BY g.vault_id",
        )?;
        s.vaults = st
            .query_map([&id[..]], |r| {
                Ok(RescueVault {
                    id: VaultId::from_bytes(r.get(0)?),
                    role: r.get(1)?,
                    grant: r.get(2)?,
                    manifests: Vec::new(),
                    records: Vec::new(),
                })
            })?
            .collect::<Result2<_>>()?;
        for v in &mut s.vaults {
            let vid = *v.id.as_bytes();
            v.manifests = blobs(
                &c,
                "SELECT manifest FROM vault_manifests WHERE vault_id = ?1 ORDER BY seq",
                &vid,
            )?;
            let mut st = c.prepare_cached(
                "SELECT vault_id, item_id, item_type, revision, vault_key_epoch, wrapped_item_key,
                        overview, details
                 FROM items WHERE vault_id = ?1 AND deleted_at IS NULL",
            )?;
            v.records = st
                .query_map(params![&vid[..]], record)?
                .collect::<Result2<_>>()?;
        }
        Ok(s)
    }
}

type Result2<T> = std::result::Result<T, rusqlite::Error>;

fn record(r: &Row<'_>) -> Result2<Record> {
    Ok(Record {
        vault_id: VaultId::from_bytes(r.get("vault_id")?),
        item_id: ItemId::from_bytes(r.get("item_id")?),
        item_type: r.get("item_type")?,
        revision: revision(r)?,
        vault_key_epoch: r.get("vault_key_epoch")?,
        wrapped_item_key: r.get("wrapped_item_key")?,
        overview: r.get("overview")?,
        details: r.get("details")?,
    })
}

fn blobs(c: &Connection, sql: &str, id: &[u8; 16]) -> Result<Vec<Vec<u8>>> {
    let mut st = c.prepare_cached(sql)?;
    let rows = st
        .query_map([&id[..]], |r| r.get(0))?
        .collect::<Result2<_>>()?;
    Ok(rows)
}

/// SQLite's integers are signed; a negative revision isn't one.
fn revision(r: &Row<'_>) -> Result2<u64> {
    let v: i64 = r.get("revision")?;
    u64::try_from(v).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(3, v))
}
