//! The MDS lifecycle (api.md §20.2–§20.3): load the cached BLOB at start, refresh it on a timer,
//! import one from a file, and apply each new BLOB to the registered keys (flags, alerts, the
//! `keys_below_authenticator_policy` banner, filling the MDS columns of older rows).

use rusqlite::{Connection, params};

use super::{MdsData, MdsError, VerifiedBlob, fetch, rules};
use crate::db::mds::{self as store, MdsCacheRow};
use crate::error::ApiResult;
use crate::pki::{self, Crl};
use crate::policy::ServerPolicyConfig;
use crate::routes::misc::push::{Alert, enqueue_alert, enqueue_alert_note};
use crate::state::AppState;

const DAY_MS: i64 = 86_400_000;

/// Loads and re-verifies the cached BLOB (if any) and installs it with the configured criteria;
/// returns its `no`. A cached BLOB that no longer verifies is not used (logged), and the server
/// falls back to `without_mds`.
pub fn load_at_start(conn: &Connection, policy: &ServerPolicyConfig) -> ApiResult<Option<u64>> {
    let Some(row) = store::get(conn)? else {
        super::install(None);
        return Ok(None);
    };
    let crls: Vec<Crl> = row.crls.iter().filter_map(|d| Crl::parse(d).ok()).collect();
    let jwt = String::from_utf8_lossy(&row.blob);
    match super::reverify_cached(&jwt, &crls, pki::system_time(row.verified_at)) {
        Ok(payload) => {
            let no = payload.no;
            let data = MdsData::new(payload, rules::Criteria::from_policy(policy.authenticators));
            apply_to_credentials(conn, &data, row.verified_at, false)?;
            super::install(Some(data));
            Ok(Some(no))
        }
        Err(e) => {
            tracing::error!(
                reason = e.as_str(),
                "cached FIDO metadata no longer verifies; not used"
            );
            super::install(None);
            Ok(None)
        }
    }
}

/// Stores a verified BLOB, installs it, and applies it to the registered keys (alerts on). Call in
/// a write transaction: the `no` rule of api.md §20.2 step 4 is checked again against the cached row
/// here (IP-9 review L6, D94), since another writer (the refresh job, `pvault-admin mds import`/
/// `fetch`) may have stored a newer BLOB after the caller's check: equal → `Unchanged`, lower →
/// `Rollback`, and nothing is written.
pub fn store_and_install(
    conn: &Connection,
    policy: &ServerPolicyConfig,
    jwt: &str,
    etag: Option<String>,
    verified: VerifiedBlob,
    source: &str,
    now: i64,
) -> ApiResult<Result<u64, MdsError>> {
    let no = verified.payload.no;
    match store::cached_no(conn)? {
        Some(c) if no == c => return Ok(Err(MdsError::Unchanged)),
        Some(c) if no < c => return Ok(Err(MdsError::Rollback)),
        _ => {}
    }
    store::put(
        conn,
        &MdsCacheRow {
            no,
            next_update: verified.payload.next_update.clone(),
            etag,
            fetched_at: now,
            verified_at: now,
            source: source.to_owned(),
            blob: jwt.as_bytes().to_vec(),
            crls: verified.crls.iter().map(|c| c.der.clone()).collect(),
        },
    )?;
    store::set_meta_time(conn, store::META_CRL_OK_AT, now)?;
    let data = MdsData::new(
        verified.payload,
        rules::Criteria::from_policy(policy.authenticators),
    );
    apply_to_credentials(conn, &data, now, true)?;
    super::install(Some(data));
    Ok(Ok(no))
}

/// api.md §20.3 for every registered credential:
/// - fills `cert_level`, `mds_no` and `model` of rows registered without metadata (the first BLOB);
/// - sets `mds_flag` for a model with a compromise or `REVOKED` report and, when `alert`, pushes one
///   high-priority alert per newly flagged key (`mds_compromise`, always on);
/// - sets `accounts.keys_below_authenticator_policy` where a key fails the current criteria.
pub fn apply_to_credentials(
    conn: &Connection,
    data: &MdsData,
    now: i64,
    alert: bool,
) -> ApiResult<()> {
    let mut st = conn.prepare(
        "SELECT credential_id, account_id, aaguid, nickname, model, cert_level, mds_flag, active
         FROM webauthn_credentials",
    )?;
    type Row = (
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
        String,
        String,
        Option<String>,
        Option<String>,
        i64,
    );
    let rows: Vec<Row> = st
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        })?
        .collect::<Result<_, _>>()?;
    drop(st);
    let mut below: std::collections::BTreeMap<Vec<u8>, bool> = std::collections::BTreeMap::new();
    let no = i64::try_from(data.payload.no).unwrap_or(i64::MAX);
    for (cred, account, aaguid, nickname, model, level, flag, active) in rows {
        let entry = <[u8; 16]>::try_from(aaguid.as_slice())
            .ok()
            .and_then(|a| data.payload.entries.get(&a).map(|e| (a, e)));
        let acct_below = below.entry(account.clone()).or_insert(false);
        let Some((a, e)) = entry else {
            // A model the BLOB doesn't list doesn't meet the MDS criteria either.
            if active != 0 {
                *acct_below = true;
            }
            continue;
        };
        if level.is_none() {
            let new_model = if e.description.is_empty() {
                model.clone()
            } else {
                e.description.clone()
            };
            conn.execute(
                "UPDATE webauthn_credentials SET cert_level = ?2, mds_no = ?3, model = ?4
                 WHERE credential_id = ?1",
                params![cred, e.level().map(rules::Level::as_str), no, new_model],
            )?;
        }
        if let Some(status) = e.compromise() {
            let s = status.as_str().to_owned();
            if flag.as_deref() != Some(s.as_str()) {
                conn.execute(
                    "UPDATE webauthn_credentials SET mds_flag = ?2 WHERE credential_id = ?1",
                    params![cred, s],
                )?;
                if alert && flag.is_none() {
                    let note = format!(
                        "Security key {} ({}): FIDO reports {s}. Replace it.",
                        crate::routes::misc::push::clean_name(&nickname),
                        crate::routes::misc::push::clean_name(&model)
                    );
                    enqueue_alert_note(conn, now, Alert::MdsCompromise, None, None, Some(&note))?;
                }
            }
        }
        if active != 0 && data.judge(&a).is_err() {
            *acct_below = true;
        }
    }
    for (account, b) in below {
        conn.execute(
            "UPDATE accounts SET keys_below_authenticator_policy = ?2 WHERE account_id = ?1",
            params![account, i64::from(b)],
        )?;
    }
    Ok(())
}

/// What a refresh did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refreshed {
    /// The terms aren't accepted: nothing was downloaded (D86).
    TermsNotAccepted,
    /// `304`, or the same `no`: nothing new.
    Unchanged,
    /// A new BLOB with this `no` is in use.
    Installed(u64),
    /// Refused or failed; the previous BLOB (if any) stays.
    Failed(MdsError),
}

/// One refresh (api.md §20.2): conditional GET, verify, store, install, apply; failures keep the
/// previous BLOB and alert once a day; staleness alerts weekly; CRL trouble after 7 days daily.
pub async fn refresh(state: &AppState, force: bool) -> Refreshed {
    let policy = &state.config.policy;
    if !policy.mds_terms_accepted {
        return Refreshed::TermsNotAccepted;
    }
    let now = state.now();
    let cached = state.db.read(store::get).await.ok().flatten();
    if !force
        && let Some(c) = &cached
        && now - c.fetched_at < policy.mds_refresh_s * 1000
    {
        stale_checks(state, c, now).await;
        return Refreshed::Unchanged;
    }
    let etag = cached.as_ref().and_then(|c| c.etag.clone());
    let fetched = fetch::fetch_blob_detailed(policy.mds_url(), etag.as_deref())
        .await
        .map_err(|f| {
            // D100 Q5: the status tells rate limiting from a network failure.
            if let Some(status) = f.status {
                tracing::warn!(
                    status,
                    retry_after = f.retry_after.as_deref().unwrap_or("-"),
                    "FIDO metadata download refused"
                );
            }
            f.error
        });
    let outcome = match fetched {
        Ok(fetch::Fetched::NotModified) => {
            let _ = state
                .db
                .write(move |c| store::note_not_modified(c, now))
                .await;
            Refreshed::Unchanged
        }
        Ok(fetch::Fetched::Blob { jwt, etag }) => {
            let stored: Vec<Crl> = cached
                .as_ref()
                .map(|c| c.crls.iter().filter_map(|d| Crl::parse(d).ok()).collect())
                .unwrap_or_default();
            let cached_no = cached.as_ref().map(|c| c.no);
            match fetch::verify_with_crls(&jwt, &[], &stored, cached_no, now, false).await {
                Ok(v) => {
                    let p = policy.clone();
                    match state
                        .db
                        .write(move |c| store_and_install(c, &p, &jwt, etag, v, "fetched", now))
                        .await
                    {
                        Ok(Ok(no)) => Refreshed::Installed(no),
                        Ok(Err(MdsError::Unchanged)) => Refreshed::Unchanged,
                        Ok(Err(e)) => Refreshed::Failed(e),
                        Err(_) => Refreshed::Failed(MdsError::Fetch),
                    }
                }
                Err(MdsError::Unchanged) => {
                    let _ = state
                        .db
                        .write(move |c| store::note_not_modified(c, now))
                        .await;
                    Refreshed::Unchanged
                }
                Err(e) => Refreshed::Failed(e),
            }
        }
        Err(e) => Refreshed::Failed(e),
    };
    if let Refreshed::Failed(e) = outcome {
        tracing::warn!(
            reason = e.as_str(),
            "FIDO metadata refresh failed; previous BLOB kept"
        );
        let alert = if e == MdsError::Rollback {
            Some(Alert::MdsRollback)
        } else if e == MdsError::CrlMissing {
            None // handled by the 7-day CRL rule below
        } else {
            Some(Alert::MdsVerifyFailed)
        };
        if let Some(a) = alert {
            let _ = state
                .db
                .write(move |c| {
                    let last = store::meta_time(c, store::META_FAIL_ALERTED_AT)?;
                    if a == Alert::MdsRollback || last.is_none_or(|t| now - t >= DAY_MS) {
                        enqueue_alert(c, now, a, None, None)?;
                        store::set_meta_time(c, store::META_FAIL_ALERTED_AT, now)?;
                    }
                    Ok(())
                })
                .await;
        }
    }
    if let Some(c) = state.db.read(store::get).await.ok().flatten() {
        stale_checks(state, &c, now).await;
    }
    outcome
}

/// The weekly stale alert and the 7-day CRL alert (api.md §20.2), plus a CRL re-check of the cached
/// chain so `crl_ok_at` keeps moving while the BLOB itself is unchanged.
async fn stale_checks(state: &AppState, cached: &MdsCacheRow, now: i64) {
    let jwt = String::from_utf8_lossy(&cached.blob).into_owned();
    let stored: Vec<Crl> = cached
        .crls
        .iter()
        .filter_map(|d| Crl::parse(d).ok())
        .collect();
    let crl_ok = match super::verify_jws(&jwt, pki::system_time(cached.verified_at)) {
        Ok(signed) => {
            let at = pki::system_time(now);
            let mut crls = stored.clone();
            if super::check_crls(&signed.chain, &signed.root, &crls, at).is_err() {
                crls.extend(fetch::fetch_crls(&super::crl_urls(&signed.chain)).await);
            }
            super::check_crls(&signed.chain, &signed.root, &crls, at)
                .ok()
                .map(|used| used.into_iter().map(|c| c.der).collect::<Vec<_>>())
        }
        Err(_) => None,
    };
    let stale = super::is_stale(&cached.next_update, now);
    let _ = state
        .db
        .write(move |c| {
            if let Some(ders) = &crl_ok {
                store::set_crls(c, ders)?;
                store::set_meta_time(c, store::META_CRL_OK_AT, now)?;
            } else {
                let ok_at = store::meta_time(c, store::META_CRL_OK_AT)?.unwrap_or(0);
                let last = store::meta_time(c, store::META_FAIL_ALERTED_AT)?;
                if now - ok_at > 7 * DAY_MS && last.is_none_or(|t| now - t >= DAY_MS) {
                    enqueue_alert(c, now, Alert::MdsCrlStale, None, None)?;
                    store::set_meta_time(c, store::META_FAIL_ALERTED_AT, now)?;
                }
            }
            if stale {
                let last = store::meta_time(c, store::META_STALE_ALERTED_AT)?;
                if last.is_none_or(|t| now - t >= 7 * DAY_MS) {
                    enqueue_alert(c, now, Alert::MdsStale, None, None)?;
                    store::set_meta_time(c, store::META_STALE_ALERTED_AT, now)?;
                }
            }
            Ok(())
        })
        .await;
}

/// `pvault-admin mds import FILE --crl FILE…` (api.md §20.2): the same verification, offline, with
/// the given CRLs plus the stored ones; stored with `source = imported`. Call in a write transaction
/// (`pvault-admin` runs it in one), so the `no` check and the store are one step.
pub fn import(
    conn: &Connection,
    policy: &ServerPolicyConfig,
    jwt: &str,
    crl_ders: &[Vec<u8>],
    now: i64,
) -> Result<u64, MdsError> {
    let extra: Vec<Crl> = crl_ders
        .iter()
        .map(|d| Crl::parse(d).map_err(|_| MdsError::CrlMissing))
        .collect::<Result<_, _>>()?;
    let cached = store::get(conn).map_err(|_| MdsError::Fetch)?;
    let stored: Vec<Crl> = cached
        .as_ref()
        .map(|c| c.crls.iter().filter_map(|d| Crl::parse(d).ok()).collect())
        .unwrap_or_default();
    let crls: Vec<Crl> = extra.into_iter().chain(stored).collect();
    let v = super::verify_blob(jwt, &crls, cached.map(|c| c.no), pki::system_time(now))?;
    store_and_install(conn, policy, jwt, None, v, "imported", now).map_err(|_| MdsError::Fetch)?
}

/// The refresh job (hourly tick; downloads only when `mds_refresh` has passed since the last fetch,
/// api.md §20.2).
pub async fn job(state: AppState) {
    // A BLOB stored by `pvault-admin mds import` / `fetch` while the server runs: pick it up.
    let installed = super::current().map(|d| d.payload.no);
    if let Ok(cached) = state.db.read(store::cached_no).await
        && cached.is_some()
        && cached != installed
    {
        let p = state.config.policy.clone();
        if let Ok(Some(no)) = state.db.write(move |c| load_at_start(c, &p)).await {
            tracing::info!(no, "FIDO metadata reloaded from the cache");
        }
    }
    match refresh(&state, false).await {
        Refreshed::Installed(no) => tracing::info!(no, "FIDO metadata updated"),
        Refreshed::Failed(e) => tracing::warn!(reason = e.as_str(), "FIDO metadata refresh failed"),
        Refreshed::Unchanged | Refreshed::TermsNotAccepted => {}
    }
}
