//! Downloading the MDS BLOB (conditional on the stored ETag) and the CRLs of its chain (api.md
//! §20.2), and the refresh that the job and `pvault-admin mds fetch` share.
//!
//! The BLOB comes over HTTPS only. CRLs are fetched over the `http://` distribution points the
//! certificates list (they are signed, so the transport adds nothing; GlobalSign serves them over
//! plain http); `https://` points work too.

use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::Full;
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

use super::{MdsError, VerifiedBlob};
use crate::pki::{self, Crl};
use crate::routes::misc::outbound::{self, HttpClient};

/// The BLOB is about 11 MB today; refuse anything far larger.
pub const MAX_BLOB: usize = 64 << 20;
/// A CRL of the chain is a few KB; refuse anything far larger.
pub const MAX_CRL: usize = 4 << 20;
const TIMEOUT: Duration = Duration::from_secs(60);
const CRL_TIMEOUT: Duration = Duration::from_secs(15);

/// A client that may also fetch `http://` CRLs (never used for the BLOB itself).
fn crl_client() -> HttpClient {
    let connector = HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .build();
    Client::builder(TokioExecutor::new())
        .pool_max_idle_per_host(0)
        .build(connector)
}

/// What a conditional GET returned.
#[derive(Debug)]
pub enum Fetched {
    /// `304`: unchanged since the stored ETag.
    NotModified,
    /// A new body (the raw JWT) and its ETag.
    Blob {
        /// The JWT text.
        jwt: String,
        /// The `ETag` header, if any.
        etag: Option<String>,
    },
}

/// The official MDS host a redirect may lead to besides the configured URL's own host (api.md §20.2:
/// `mds3.fidoalliance.org` redirects there).
pub const OFFICIAL_MDS_HOST: &str = "mds.fidoalliance.org";

/// The host of an `https://` URL (lower case, without port or user info), `None` for anything else.
fn https_host(url: &str) -> Option<String> {
    let uri: http::Uri = url.parse().ok()?;
    if uri.scheme_str() != Some("https") {
        return None;
    }
    let auth = uri.authority()?.as_str();
    if auth.contains('@') {
        return None;
    }
    Some(uri.host()?.to_ascii_lowercase())
}

/// Whether a redirect from the configured `url` to `location` may be followed (IP-9 review M2,
/// D94): HTTPS only, to the configured URL's own host or to [`OFFICIAL_MDS_HOST`]. The BLOB is
/// verified either way; this keeps the server from fetching from wherever a redirect points.
pub fn redirect_allowed(url: &str, location: &str) -> bool {
    match (https_host(url), https_host(location)) {
        (Some(from), Some(to)) => to == from || to == OFFICIAL_MDS_HOST,
        _ => false,
    }
}

/// Why a download failed (D100 Q5): the [`MdsError`], plus the HTTP status and `Retry-After` when
/// the server answered, so an admin can tell rate limiting from a network failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchFailure {
    /// The error kind ([`MdsError::Fetch`] or [`MdsError::Malformed`]).
    pub error: MdsError,
    /// The HTTP status of an answer other than 200 / 304 / an allowed redirect.
    pub status: Option<u16>,
    /// Its `Retry-After` header (at most 64 characters, printable ASCII only).
    pub retry_after: Option<String>,
}

impl From<MdsError> for FetchFailure {
    fn from(error: MdsError) -> Self {
        Self {
            error,
            status: None,
            retry_after: None,
        }
    }
}

impl std::fmt::Display for FetchFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.status {
            Some(s) => {
                write!(f, "HTTP {s}")?;
                if let Some(r) = &self.retry_after {
                    write!(f, " (Retry-After: {r})")?;
                }
                Ok(())
            }
            None => f.write_str(self.error.as_str()),
        }
    }
}

/// GETs `url` (HTTPS), with `If-None-Match: etag` when one is stored. Follows one redirect over
/// HTTPS to the same host or to [`OFFICIAL_MDS_HOST`] (`mds3.fidoalliance.org` →
/// `mds.fidoalliance.org`, [`redirect_allowed`]).
pub async fn fetch_blob(url: &str, etag: Option<&str>) -> Result<Fetched, MdsError> {
    fetch_blob_detailed(url, etag).await.map_err(|e| e.error)
}

/// As [`fetch_blob`], with the HTTP status of a refused download ([`FetchFailure`]).
pub async fn fetch_blob_detailed(url: &str, etag: Option<&str>) -> Result<Fetched, FetchFailure> {
    let client = outbound::client();
    let mut target = url.to_owned();
    for _ in 0..2 {
        if !target.starts_with("https://") {
            return Err(MdsError::Fetch.into());
        }
        let mut b = Request::get(&target).header(header::USER_AGENT, "pvault-server-mds");
        if let Some(e) = etag {
            b = b.header(header::IF_NONE_MATCH, e);
        }
        let req = b
            .body(Full::new(Bytes::new()))
            .map_err(|_| MdsError::Fetch)?;
        let resp = tokio::time::timeout(TIMEOUT, client.request(req))
            .await
            .map_err(|_| MdsError::Fetch)?
            .map_err(|_| MdsError::Fetch)?;
        let status = resp.status();
        if status.is_redirection() && status != StatusCode::NOT_MODIFIED {
            let next = resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
                .ok_or(MdsError::Fetch)?;
            if !redirect_allowed(url, &next) {
                tracing::warn!("FIDO metadata redirect to another host refused");
                return Err(MdsError::Fetch.into());
            }
            target = next;
            continue;
        }
        if status == StatusCode::NOT_MODIFIED {
            return Ok(Fetched::NotModified);
        }
        if status != StatusCode::OK {
            let retry_after = resp
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .filter(|s| s.len() <= 64 && s.chars().all(|c| c.is_ascii_graphic() || c == ' '))
                .map(str::to_owned);
            return Err(FetchFailure {
                error: MdsError::Fetch,
                status: Some(status.as_u16()),
                retry_after,
            });
        }
        let new_etag = resp
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .filter(|s| s.len() <= 256)
            .map(str::to_owned);
        use http_body_util::BodyExt;
        let body = tokio::time::timeout(
            TIMEOUT,
            http_body_util::Limited::new(resp.into_body(), MAX_BLOB).collect(),
        )
        .await
        .map_err(|_| MdsError::Fetch)?
        .map_err(|_| MdsError::Fetch)?
        .to_bytes();
        let jwt = String::from_utf8(body.to_vec()).map_err(|_| MdsError::Malformed)?;
        return Ok(Fetched::Blob {
            jwt,
            etag: new_etag,
        });
    }
    Err(MdsError::Fetch.into())
}

#[cfg(test)]
mod failure_tests {
    use super::*;

    #[test]
    fn a_refused_download_names_its_status() {
        // D100 Q5: "download failed: HTTP 429 (Retry-After: 3600)", not "download failed: fetch".
        let f = FetchFailure {
            error: MdsError::Fetch,
            status: Some(429),
            retry_after: Some("3600".into()),
        };
        assert_eq!(f.to_string(), "HTTP 429 (Retry-After: 3600)");
        let f = FetchFailure {
            retry_after: None,
            ..f
        };
        assert_eq!(f.to_string(), "HTTP 429");
        assert_eq!(FetchFailure::from(MdsError::Fetch).to_string(), "fetch");
    }
}

/// Fetches every CRL URL; unreachable or unparsable ones are skipped (the check then finds no valid
/// CRL for that certificate).
pub async fn fetch_crls(urls: &[String]) -> Vec<Crl> {
    let client = crl_client();
    let mut out = Vec::new();
    for u in urls {
        let Ok(req) = Request::get(u.as_str())
            .header(header::USER_AGENT, "pvault-server-mds")
            .body(Full::new(Bytes::new()))
        else {
            continue;
        };
        match outbound::fetch(&client, req, CRL_TIMEOUT, MAX_CRL).await {
            Ok((StatusCode::OK, body)) => match Crl::parse(&body) {
                Ok(c) => out.push(c),
                Err(_) => tracing::warn!("MDS chain CRL does not parse"),
            },
            Ok((status, _)) => tracing::warn!(status = status.as_u16(), "MDS chain CRL refused"),
            Err(e) => tracing::warn!(kind = e.as_str(), "MDS chain CRL unreachable"),
        }
    }
    out
}

/// Verifies `jwt` with CRLs: the `extra` CRLs first (an import's `--crl` files), then the ones
/// stored from the last verification that are still current, then a download of every CRL
/// distribution point of the chain for whatever is still missing (skipped with `offline`).
pub async fn verify_with_crls(
    jwt: &str,
    extra: &[Crl],
    stored: &[Crl],
    cached_no: Option<u64>,
    now_ms: i64,
    offline: bool,
) -> Result<VerifiedBlob, MdsError> {
    let now = pki::system_time(now_ms);
    let signed = super::verify_jws(jwt, now)?;
    let mut crls: Vec<Crl> = extra.iter().chain(stored).cloned().collect();
    if super::check_crls(&signed.chain, &signed.root, &crls, now).is_err() && !offline {
        crls.extend(fetch_crls(&super::crl_urls(&signed.chain)).await);
    }
    super::verify_blob(jwt, &crls, cached_no, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// IP-9 review M2 (D94): a redirect stays on the configured host or goes to the official one.
    #[test]
    fn redirects() {
        let def = "https://mds.fidoalliance.org/";
        let old = "https://mds3.fidoalliance.org/";
        assert!(redirect_allowed(old, "https://mds.fidoalliance.org/"));
        assert!(redirect_allowed(
            old,
            "https://MDS.fidoalliance.org:443/blob"
        ));
        assert!(redirect_allowed(def, "https://mds.fidoalliance.org/other"));
        assert!(redirect_allowed(
            "https://mirror.example.com/mds",
            "https://mirror.example.com/mds/2"
        ));
        assert!(redirect_allowed(
            "https://mirror.example.com/mds",
            "https://mds.fidoalliance.org/"
        ));
        assert!(!redirect_allowed(def, "https://attacker.example/blob"));
        assert!(!redirect_allowed(def, "http://mds.fidoalliance.org/"));
        assert!(!redirect_allowed(def, "/relative"));
        assert!(!redirect_allowed(
            def,
            "https://mds.fidoalliance.org.attacker.example/"
        ));
        assert!(!redirect_allowed(def, "https://user@attacker.example/"));
        assert!(!redirect_allowed(
            old,
            "https://mds3.fidoalliance.org@attacker.example/"
        ));
        assert!(!redirect_allowed("http://mds.fidoalliance.org/", def));
    }
}
