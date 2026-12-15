//! Revocation of TPM EK chains at enrolment (crypto §26.11.1; owner D87): for every certificate of
//! the chain, its CRL if one answers, else OCSP; a revoked certificate refuses the attestation; if no
//! source answers for some certificate, the TPM is accepted and recorded "revocation unchecked".
//!
//! The server fetches only the URLs the certificates themselves list (CRL distribution points, the
//! AIA OCSP responder), over http or https, with short timeouts; the answers are signature-checked
//! (a CRL by the issuer; an OCSP response by the issuer or a delegated responder certificate the
//! issuer signed with `id-kp-OCSPSigning`), so the transport adds nothing.

use std::time::{Duration, SystemTime};

use bytes::Bytes;
use crypto_glue::traits::{DecodeDer, EncodeDer};
use crypto_glue::x509::{Certificate, ExtendedKeyUsage, ObjectIdentifier};
use http::{Request, StatusCode, header};
use http_body_util::Full;
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspRequest, OcspResponse, OcspResponseStatus,
    Request as OcspReq, TbsRequest,
};

use crate::pki::{self, Crl};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BODY: usize = 4 << 20;
const ID_KP_OCSP_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9");
const ID_PKIX_OCSP_BASIC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");

/// The chain's revocation status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Every certificate was checked and none is revoked.
    Checked,
    /// No source answered for at least one certificate (none revoked as far as known).
    Unchecked,
    /// A certificate is revoked.
    Revoked,
}

/// One certificate's status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Good per a current CRL or OCSP answer.
    Good,
    /// Revoked.
    Revoked,
    /// No source answered.
    Unknown,
}

fn http_client() -> crate::routes::misc::outbound::HttpClient {
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .build();
    hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .pool_max_idle_per_host(0)
        .build(connector)
}

/// Checks `chain` (leaf first; the last certificate's issuer is `root`).
pub async fn check_chain(chain: &[Certificate], root: &Certificate) -> Verdict {
    let now = SystemTime::now();
    let mut all = true;
    for (i, cert) in chain.iter().enumerate() {
        let issuer = chain.get(i + 1).unwrap_or(root);
        match check_one(cert, issuer, now).await {
            Status::Revoked => return Verdict::Revoked,
            Status::Good => {}
            Status::Unknown => all = false,
        }
    }
    if all {
        Verdict::Checked
    } else {
        Verdict::Unchecked
    }
}

/// CRL first, then OCSP.
pub async fn check_one(cert: &Certificate, issuer: &Certificate, now: SystemTime) -> Status {
    let client = http_client();
    for url in pki::crl_urls(cert) {
        if let Some(body) = get(&client, &url).await
            && let Ok(crl) = Crl::parse(&body)
            && crl.valid_for(issuer, now).is_ok()
        {
            return if crl.lists(cert) {
                Status::Revoked
            } else {
                Status::Good
            };
        }
    }
    for url in pki::aia_urls(cert, pki::ID_AD_OCSP) {
        if let Some(s) = ocsp(&client, &url, cert, issuer, now).await {
            return s;
        }
    }
    Status::Unknown
}

async fn get(client: &crate::routes::misc::outbound::HttpClient, url: &str) -> Option<Bytes> {
    let req = Request::get(url)
        .header(header::USER_AGENT, "pvault-server-revocation")
        .body(Full::new(Bytes::new()))
        .ok()?;
    match crate::routes::misc::outbound::fetch(client, req, TIMEOUT, MAX_BODY).await {
        Ok((StatusCode::OK, b)) => Some(b),
        Ok((s, _)) => {
            tracing::info!(
                status = s.as_u16(),
                "revocation source answered without a list"
            );
            None
        }
        Err(e) => {
            tracing::info!(kind = e.as_str(), "revocation source unreachable");
            None
        }
    }
}

/// The OCSP request body for `cert` (RFC 6960 §4.1, SHA-1 CertID as responders expect).
pub fn ocsp_request(cert: &Certificate, issuer: &Certificate) -> Option<(Vec<u8>, CertId)> {
    let id = CertId::from_cert::<sha1::Sha1>(issuer, cert).ok()?;
    let req = OcspRequest {
        tbs_request: TbsRequest {
            version: Default::default(),
            requestor_name: None,
            request_list: vec![OcspReq::new(id.clone())],
            request_extensions: None,
        },
        optional_signature: None,
    };
    Some((req.to_der().ok()?, id))
}

async fn ocsp(
    client: &crate::routes::misc::outbound::HttpClient,
    url: &str,
    cert: &Certificate,
    issuer: &Certificate,
    now: SystemTime,
) -> Option<Status> {
    let (body, id) = ocsp_request(cert, issuer)?;
    // POST (RFC 6960 Appendix A.1), then GET with the base64 request in the path (A.1 too): AMD's
    // responder answered POST with 501 on 2026-11-25.
    let post = Request::post(url)
        .header(header::CONTENT_TYPE, "application/ocsp-request")
        .header(header::USER_AGENT, "pvault-server-revocation")
        .body(Full::new(Bytes::from(body.clone())))
        .ok()?;
    if let Some(s) = ocsp_answer(client, post, &id, issuer, now).await {
        return Some(s);
    }
    let b64 = data_encoding::BASE64.encode(&body);
    let mut path = String::new();
    crate::routes::misc::outbound::form_encode(&mut path, &b64);
    let sep = if url.ends_with('/') { "" } else { "/" };
    let get = Request::get(format!("{url}{sep}{path}"))
        .header(header::USER_AGENT, "pvault-server-revocation")
        .body(Full::new(Bytes::new()))
        .ok()?;
    ocsp_answer(client, get, &id, issuer, now).await
}

async fn ocsp_answer(
    client: &crate::routes::misc::outbound::HttpClient,
    req: Request<Full<Bytes>>,
    id: &CertId,
    issuer: &Certificate,
    now: SystemTime,
) -> Option<Status> {
    let resp = match crate::routes::misc::outbound::fetch(client, req, TIMEOUT, MAX_BODY).await {
        Ok((StatusCode::OK, b)) if !b.is_empty() => b,
        Ok((s, _)) => {
            tracing::info!(status = s.as_u16(), "OCSP responder gave no answer");
            return None;
        }
        Err(e) => {
            tracing::info!(kind = e.as_str(), "OCSP responder unreachable");
            return None;
        }
    };
    parse_ocsp(&resp, id, issuer, now)
}

/// Verifies an OCSP response for `id` (signed by `issuer` or its delegated responder) and returns the
/// status; `None` when it doesn't answer usably (not successful, bad signature, stale, other cert).
pub fn parse_ocsp(
    der: &[u8],
    id: &CertId,
    issuer: &Certificate,
    now: SystemTime,
) -> Option<Status> {
    let r = OcspResponse::from_der(der).ok()?;
    if r.response_status != OcspResponseStatus::Successful {
        return None;
    }
    let rb = r.response_bytes?;
    if rb.response_type != ID_PKIX_OCSP_BASIC {
        return None;
    }
    let basic = BasicOcspResponse::from_der(rb.response.as_bytes()).ok()?;
    let tbs = basic.tbs_response_data.to_der().ok()?;
    let sig = basic.signature.as_bytes()?;
    let alg = basic.signature_algorithm.oid;
    let signed_by_issuer = pki::verify_signature(&tbs, sig, alg, issuer).is_ok();
    if !signed_by_issuer {
        // A delegated responder: a certificate in `certs` issued (and signed) by the issuer, with
        // id-kp-OCSPSigning, valid now, that signed the response.
        let ok = basic.certs.as_deref().unwrap_or_default().iter().any(|rc| {
            let t = rc.tbs_certificate();
            t.issuer() == issuer.tbs_certificate().subject()
                && rc.tbs_certificate().to_der().ok().is_some_and(|d| {
                    rc.signature()
                        .as_bytes()
                        .is_some_and(|s| pki::verify_signature(&d, s, pki::cert_sig_alg(rc), issuer).is_ok())
                })
                && matches!(t.get_extension::<ExtendedKeyUsage>(), Ok(Some((_, eku))) if eku.0.contains(&ID_KP_OCSP_SIGNING))
                && {
                    let v = t.validity();
                    let n = pki::unix_s(now);
                    v.not_before.to_unix_duration().as_secs() <= n && n <= v.not_after.to_unix_duration().as_secs()
                }
                && pki::verify_signature(&tbs, sig, alg, rc).is_ok()
        });
        if !ok {
            return None;
        }
    }
    let n = pki::unix_s(now);
    let single = basic
        .tbs_response_data
        .responses
        .iter()
        .find(|s| s.cert_id == *id)?;
    if single.this_update.0.to_unix_duration().as_secs() > n + 300 {
        return None;
    }
    if let Some(next) = &single.next_update
        && next.0.to_unix_duration().as_secs() < n
    {
        return None;
    }
    Some(match single.cert_status {
        CertStatus::Good(_) => Status::Good,
        CertStatus::Revoked(_) => Status::Revoked,
        CertStatus::Unknown(_) => return None,
    })
}
