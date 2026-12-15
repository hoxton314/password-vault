//! `pvault-admin mds …` (api.md §20.2, D86): the FIDO metadata BLOB, verified with the server's own
//! code (`pvault_server::webauthn::mds`) and stored in the server's database. The running server
//! picks a newly stored BLOB up within an hour (its refresh job compares the cached `no`), or at its
//! next start.
//!
//! - `mds fetch <db> --accept-terms [--url URL] [--policy FILE]`: download (over HTTPS), fetch the
//!   chain's CRLs, verify, store. `--accept-terms` states that the admin accepted FIDO's Metadata
//!   Legal Terms (`setup.sh` passes it only after asking); nothing is downloaded without it.
//! - `mds import <db> <blob file> [--crl FILE]… [--policy FILE]`: the same verification offline, with
//!   CRL files the admin brought along (plus the CRLs stored from the last verification).
//! - `mds status <db>`: the cached `no`, `nextUpdate`, source and times.
//!
//! `--policy` names `policy.toml`, for the accepted-authenticator criteria used to flag existing keys
//! (`keys_below_authenticator_policy`); without it Strict is used, and the server recomputes the flags
//! with its own policy when it loads the BLOB.

use std::path::Path;

use pvault_server::policy::ServerPolicyConfig;
use pvault_server::webauthn::mds::{self, fetch, service};

use crate::{AdminResult, db, when};

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn policy(file: Option<&str>) -> AdminResult<ServerPolicyConfig> {
    match file {
        None => Ok(ServerPolicyConfig::STRICT),
        Some(p) => {
            let text = std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?;
            ServerPolicyConfig::from_policy_toml(&text).map_err(|e| format!("policy: {e}"))
        }
    }
}

fn open(path: &Path) -> AdminResult<rusqlite::Connection> {
    let c = db::open_existing(path)?;
    if db::schema_version(&c)? < 10 {
        return Err(
            "the database predates FIDO metadata support: start the new server once".into(),
        );
    }
    Ok(c)
}

fn stored(
    c: &rusqlite::Connection,
    p: &ServerPolicyConfig,
    r: Result<u64, mds::MdsError>,
) -> AdminResult<String> {
    let _ = (c, p);
    match r {
        Ok(no) => Ok(format!("FIDO metadata no {no} verified and stored")),
        Err(mds::MdsError::Unchanged) => Ok("FIDO metadata unchanged (same no)".into()),
        Err(e) => Err(format!("FIDO metadata refused: {}", e.as_str())),
    }
}

/// `mds import`.
pub fn import(
    path: &Path,
    blob_file: &str,
    crl_files: &[&str],
    policy_file: Option<&str>,
) -> AdminResult<String> {
    let p = policy(policy_file)?;
    let md = std::fs::metadata(blob_file).map_err(|e| format!("{blob_file}: {e}"))?;
    if md.len() > fetch::MAX_BLOB as u64 {
        return Err(format!("{blob_file} is too large"));
    }
    let jwt = std::fs::read_to_string(blob_file).map_err(|e| format!("{blob_file}: {e}"))?;
    let mut crls = Vec::new();
    for f in crl_files {
        crls.push(std::fs::read(f).map_err(|e| format!("{f}: {e}"))?);
    }
    let mut c = open(path)?;
    // One write transaction: the server's `no` check and the store happen together (IP-9 review L6).
    let r = pvault_server::db::run_tx(
        &mut c,
        |tx| Ok(service::import(tx, &p, &jwt, &crls, now_ms())),
        false,
    )
    .map_err(|e| e.code.to_owned())?;
    stored(&c, &p, r)
}

/// `mds fetch`.
pub fn fetch_and_store(
    path: &Path,
    url: Option<&str>,
    policy_file: Option<&str>,
) -> AdminResult<String> {
    let p = policy(policy_file)?;
    let url = url.unwrap_or(p.mds_url()).to_owned();
    let mut c = open(path)?;
    let cached = pvault_server::db::mds::get(&c).map_err(|e| e.code.to_owned())?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    let now = now_ms();
    let fetched = rt
        .block_on(fetch::fetch_blob_detailed(&url, None))
        .map_err(|e| format!("download failed: {e}"))?;
    let fetch::Fetched::Blob { jwt, etag } = fetched else {
        return Ok("FIDO metadata unchanged".into());
    };
    let stored_crls: Vec<pvault_server::pki::Crl> = cached
        .as_ref()
        .map(|r| {
            r.crls
                .iter()
                .filter_map(|d| pvault_server::pki::Crl::parse(d).ok())
                .collect()
        })
        .unwrap_or_default();
    let v = rt.block_on(fetch::verify_with_crls(
        &jwt,
        &[],
        &stored_crls,
        cached.as_ref().map(|r| r.no),
        now,
        false,
    ));
    // The store re-checks `no` against the cached row in its own write transaction (IP-9 review L6):
    // the running server may have stored a newer BLOB during the download.
    let r = match v {
        Ok(v) => pvault_server::db::run_tx(
            &mut c,
            |tx| service::store_and_install(tx, &p, &jwt, etag, v, "fetched", now),
            false,
        )
        .unwrap_or(Err(mds::MdsError::Fetch)),
        Err(e) => Err(e),
    };
    stored(&c, &p, r)
}

/// `mds status`.
pub fn status(path: &Path) -> AdminResult<String> {
    let c = open(path)?;
    match pvault_server::db::mds::get(&c).map_err(|e| e.code.to_owned())? {
        None => Ok("no FIDO metadata".into()),
        Some(r) => Ok(format!(
            "no {}\nnext_update {}\nsource {}\nfetched {}\nverified {}",
            r.no,
            r.next_update,
            r.source,
            when(Some(r.fetched_at)),
            when(Some(r.verified_at))
        )),
    }
}
