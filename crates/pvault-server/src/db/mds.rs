//! `mds_cache` (data-model §20.4, api.md §20.2): the verified FIDO metadata BLOB, singleton row.

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::{ApiError, ApiResult};

/// The cached BLOB row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdsCacheRow {
    /// BLOB serial.
    pub no: u64,
    /// `nextUpdate` as the BLOB states it.
    pub next_update: String,
    /// The download's ETag.
    pub etag: Option<String>,
    /// Downloaded or imported, ms.
    pub fetched_at: i64,
    /// Verified (chain, CRLs, `no`), ms. Re-verification at load uses this time.
    pub verified_at: i64,
    /// `fetched` / `imported`.
    pub source: String,
    /// The raw JWT.
    pub blob: Vec<u8>,
    /// The CRLs used (DER), in chain order.
    pub crls: Vec<Vec<u8>>,
}

/// `server_meta` key: the last time every chain certificate had a valid CRL (ms, decimal).
pub const META_CRL_OK_AT: &str = "mds_crl_ok_at";
/// `server_meta` key: the last verification-failure alert (one per day).
pub const META_FAIL_ALERTED_AT: &str = "mds_fail_alerted_at";
/// `server_meta` key: the last stale alert (one per week).
pub const META_STALE_ALERTED_AT: &str = "mds_stale_alerted_at";
/// `server_meta` key: the last "no MDS data" alert for `without_mds` servers (one per week).
pub const META_NONE_ALERTED_AT: &str = "mds_none_alerted_at";

/// A timestamp kept in `server_meta`.
pub fn meta_time(conn: &Connection, key: &str) -> ApiResult<Option<i64>> {
    Ok(crate::db::meta::get(conn, key)?.and_then(|v| std::str::from_utf8(&v).ok()?.parse().ok()))
}

/// Sets a timestamp kept in `server_meta`.
pub fn set_meta_time(conn: &Connection, key: &str, at: i64) -> ApiResult<()> {
    crate::db::meta::set(conn, key, at.to_string().as_bytes())
}

#[derive(Serialize, Deserialize)]
struct StoredCrl {
    #[serde(with = "serde_bytes_vec")]
    der: Vec<u8>,
    next_update: Option<u64>,
}

mod serde_bytes_vec {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let v = ciborium::Value::deserialize(d)?;
        v.into_bytes()
            .map_err(|_| serde::de::Error::custom("expected a byte string"))
    }
}

fn encode_crls(crls: &[Vec<u8>]) -> ApiResult<Vec<u8>> {
    let items: Vec<StoredCrl> = crls
        .iter()
        .map(|d| StoredCrl {
            next_update: crate::pki::Crl::parse(d)
                .ok()
                .and_then(|c| c.next_update_s()),
            der: d.clone(),
        })
        .collect();
    let mut out = Vec::new();
    ciborium::into_writer(&items, &mut out).map_err(|_| ApiError::internal())?;
    Ok(out)
}

fn decode_crls(b: Option<Vec<u8>>) -> Vec<Vec<u8>> {
    let Some(b) = b else { return Vec::new() };
    ciborium::from_reader::<Vec<StoredCrl>, _>(b.as_slice())
        .map(|v| v.into_iter().map(|c| c.der).collect())
        .unwrap_or_default()
}

/// The cached row, if any.
pub fn get(conn: &Connection) -> ApiResult<Option<MdsCacheRow>> {
    Ok(conn
        .query_row(
            "SELECT no, next_update, etag, fetched_at, verified_at, source, blob, crls
             FROM mds_cache WHERE id = 1",
            [],
            |r| {
                Ok(MdsCacheRow {
                    no: u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
                    next_update: r.get(1)?,
                    etag: r.get(2)?,
                    fetched_at: r.get(3)?,
                    verified_at: r.get(4)?,
                    source: r.get(5)?,
                    blob: r.get(6)?,
                    crls: decode_crls(r.get(7)?),
                })
            },
        )
        .optional()?)
}

/// The cached `no` only (cheap: the BLOB isn't read).
pub fn cached_no(conn: &Connection) -> ApiResult<Option<u64>> {
    Ok(conn
        .query_row("SELECT no FROM mds_cache WHERE id = 1", [], |r| {
            r.get::<_, i64>(0)
        })
        .optional()?
        .and_then(|n| u64::try_from(n).ok()))
}

/// Replaces the cached BLOB (a newer verified one).
pub fn put(conn: &Connection, row: &MdsCacheRow) -> ApiResult<()> {
    conn.execute(
        "INSERT INTO mds_cache (id, no, next_update, etag, fetched_at, verified_at, source, blob, crls)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT (id) DO UPDATE SET no = excluded.no, next_update = excluded.next_update,
             etag = excluded.etag, fetched_at = excluded.fetched_at, verified_at = excluded.verified_at,
             source = excluded.source, blob = excluded.blob, crls = excluded.crls",
        params![
            i64::try_from(row.no).map_err(|_| ApiError::internal())?,
            row.next_update,
            row.etag,
            row.fetched_at,
            row.verified_at,
            row.source,
            row.blob,
            encode_crls(&row.crls)?,
        ],
    )?;
    Ok(())
}

/// The CRL set re-checked fine (stored for the next verification).
pub fn set_crls(conn: &Connection, crls: &[Vec<u8>]) -> ApiResult<()> {
    conn.execute(
        "UPDATE mds_cache SET crls = ?1 WHERE id = 1",
        params![encode_crls(crls)?],
    )?;
    Ok(())
}

/// The ETag answered 304 at `at` (the fetch worked; nothing changed).
pub fn note_not_modified(conn: &Connection, at: i64) -> ApiResult<()> {
    conn.execute("UPDATE mds_cache SET fetched_at = ?1 WHERE id = 1", [at])?;
    Ok(())
}
