//! FIDO Metadata Service v3 (api.md §20, D77, D86): fetching, verifying and caching the MDS BLOB, the
//! accepted-authenticator rules, and flags on registered keys.
//!
//! - **Verification** ([`verify_blob`], api.md §20.2): the JWS `alg` is RS256 or ES256; `x5c` chains
//!   to a pinned root ([`roots`]: GlobalSign Root R46 and Root CA - R3, pinned by SHA-256 of their
//!   DER) and its leaf is the FIDO MDS signer ([`MDS_SIGNER_NAME`], D94); every certificate of the chain is checked against its CRL ([`check_crls`]); `no` must be
//!   strictly greater than the cached one. Only then is the payload parsed ([`rules::parse_payload`]).
//! - **Cache** ([`crate::db::mds`]): the raw JWT, `no`, `nextUpdate`, ETag, the CRLs used. Re-verified
//!   at every load (chain and signature as of the time it was verified, so an offline server keeps
//!   using it past its certificates' lifetime, api.md §20.2 "Stale data").
//! - **State** ([`current`]): the payload of the verified BLOB in use, process-wide (one server per
//!   process), with the AAGUID-to-CA list built from the entries that pass §20.1 under the configured
//!   `authenticators`.
//! - **No bundled data** (D86): nothing here contains MDS data; a server gets it by `pvault-admin mds
//!   fetch` / `mds import` or the refresh job, after the admin accepted FIDO's terms.

pub mod fetch;
pub mod rules;
pub mod service;

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::SystemTime;

use crypto_glue::traits::{DecodeDer, OwnedToRef};
use crypto_glue::x509::Certificate;
use crypto_glue::x509::oiddb::rfc5912;
use serde::Deserialize;
use webauthn_rs::prelude::{AttestationCaList, AttestationCaListBuilder, Uuid};

use crate::pki::{self, Crl, PkiError};
pub use rules::{Criteria, Entry, Level, Payload, Refusal, Status};

/// The pinned MDS roots (api.md §20.2): `(file name, SHA-256 of the DER)`.
pub const PINNED_ROOTS: [(&str, &[u8], [u8; 32]); 2] = [
    (
        "globalsign-root-r46.der",
        include_bytes!("roots/globalsign-root-r46.der"),
        hex32("4fa3126d8d3a11d1c4855a4f807cbad6cf919d3a5a88b03bea2c6372d93c40c9"),
    ),
    (
        "globalsign-root-r3.der",
        include_bytes!("roots/globalsign-root-r3.der"),
        hex32("cbb522d7b7f127ad6a0113865bdf1cd4102e7d0759af635a7cf4720dc963c53b"),
    ),
];

/// The only name the BLOB's signing (leaf) certificate may carry (api.md §20.2 step 2, D94): the
/// FIDO MDS signer is a GlobalSign EV TLS certificate for this host. Its subject CN and a SAN
/// `dNSName` must both be exactly this; any other certificate under the pinned roots (every
/// GlobalSign TLS customer has one) is refused. The issuing intermediate (`GlobalSign GCC R46 EV TLS
/// CA 2025` on 2026-11-25) is not pinned: GlobalSign issues a new one every year, so a pin would
/// break the refresh at the next rotation; the root pin, the leaf name and the CRLs bound it.
pub const MDS_SIGNER_NAME: &str = "mds.fidoalliance.org";

/// Whether `leaf` is the FIDO MDS signer: every subject CN is [`MDS_SIGNER_NAME`] (and there is
/// one), and the subjectAltName lists it as a `dNSName` (compared ASCII case-insensitively).
pub fn is_mds_signer(leaf: &Certificate) -> bool {
    use crypto_glue::x509::GeneralName;
    use x509_cert::ext::pkix::SubjectAltName;
    let tbs = leaf.tbs_certificate();
    let cn_oid = crypto_glue::x509::oiddb::rfc4519::COMMON_NAME;
    let mut cns = 0;
    for atv in tbs.subject().iter() {
        if atv.oid != cn_oid {
            continue;
        }
        let Ok(v) = x509_cert::ext::pkix::name::DirectoryString::try_from(&atv.value) else {
            return false;
        };
        if !v.value().eq_ignore_ascii_case(MDS_SIGNER_NAME) {
            return false;
        }
        cns += 1;
    }
    if cns == 0 {
        return false;
    }
    let Ok(Some((_, san))) = tbs.get_extension::<SubjectAltName>() else {
        return false;
    };
    san.0.iter().any(|n| match n {
        GeneralName::DnsName(d) => d.as_str().eq_ignore_ascii_case(MDS_SIGNER_NAME),
        _ => false,
    })
}

const fn hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nib(b[2 * i]) << 4) | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("hex"),
    }
}

/// The pinned roots, parsed, after checking each file against its pinned hash.
pub fn roots() -> Result<Vec<Certificate>, MdsError> {
    static ROOTS: OnceLock<Option<Vec<Certificate>>> = OnceLock::new();
    let base = ROOTS
        .get_or_init(|| {
            PINNED_ROOTS
                .iter()
                .map(|(_, der, hash)| {
                    (pki::cert_sha256(der) == *hash)
                        .then(|| pki::parse_cert(der).ok())
                        .flatten()
                })
                .collect()
        })
        .clone()
        .ok_or(MdsError::Roots)?;
    #[cfg(feature = "test-support")]
    {
        let mut v = base;
        for der in TEST_ROOTS.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            v.push(pki::parse_cert(der).map_err(|_| MdsError::Roots)?);
        }
        Ok(v)
    }
    #[cfg(not(feature = "test-support"))]
    Ok(base)
}

#[cfg(feature = "test-support")]
static TEST_ROOTS: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

/// **Test-only** (feature `test-support`, never in a release build): also trust `root_der` as an MDS
/// signing root, so tests can sign synthetic BLOBs.
#[cfg(feature = "test-support")]
pub fn trust_test_root(root_der: &[u8]) {
    let mut v = TEST_ROOTS.lock().unwrap_or_else(|e| e.into_inner());
    if !v.iter().any(|r| r == root_der) {
        v.push(root_der.to_vec());
    }
}

/// Why a BLOB was refused (logged and alerted by kind; never the BLOB's content).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MdsError {
    /// The pinned roots don't match their hashes (a build error).
    Roots,
    /// Not a JWS, or the header or payload doesn't parse.
    Malformed,
    /// `alg` isn't RS256 or ES256, or `x5c` is missing / has more than 5 certificates.
    Header,
    /// The `x5c` chain doesn't verify to a pinned root.
    Chain,
    /// The chain verifies, but its leaf isn't the FIDO MDS signer ([`MDS_SIGNER_NAME`], D94).
    Signer,
    /// The JWS signature doesn't verify under the leaf.
    Signature,
    /// A certificate of the chain is revoked.
    Revoked,
    /// No valid CRL for a certificate of the chain.
    CrlMissing,
    /// `no` equals the cached one (unchanged).
    Unchanged,
    /// `no` is lower than the cached one (rollback, alerted).
    Rollback,
    /// The download failed.
    Fetch,
}

impl MdsError {
    /// Short name (logs, audit, `pvault-admin` messages).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Roots => "roots",
            Self::Malformed => "malformed",
            Self::Header => "header",
            Self::Chain => "chain",
            Self::Signer => "signer",
            Self::Signature => "signature",
            Self::Revoked => "revoked",
            Self::CrlMissing => "crl_missing",
            Self::Unchanged => "unchanged",
            Self::Rollback => "rollback",
            Self::Fetch => "fetch",
        }
    }
}

#[derive(Deserialize)]
struct JwsHeader {
    alg: String,
    #[serde(default)]
    x5c: Vec<String>,
}

/// A BLOB whose JWS and chain verified (CRLs not yet checked).
#[derive(Debug, Clone)]
pub struct SignedBlob {
    /// The certificates of `x5c`, leaf first.
    pub chain: Vec<Certificate>,
    /// The pinned root that signed the chain.
    pub root: Certificate,
    /// The payload JSON.
    pub payload_json: Vec<u8>,
}

fn b64url(s: &str) -> Result<Vec<u8>, MdsError> {
    data_encoding::BASE64URL_NOPAD
        .decode(s.as_bytes())
        .map_err(|_| MdsError::Malformed)
}

/// Steps 1–2 of api.md §20.2: the JWS `alg`, the `x5c` chain to a pinned root at `at`, the signature.
pub fn verify_jws(jwt: &str, at: SystemTime) -> Result<SignedBlob, MdsError> {
    let jwt = jwt.trim();
    let mut parts = jwt.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(MdsError::Malformed);
    };
    let header: JwsHeader = serde_json::from_slice(&b64url(h)?).map_err(|_| MdsError::Malformed)?;
    if header.x5c.is_empty() || header.x5c.len() > 5 {
        return Err(MdsError::Header);
    }
    let chain = header
        .x5c
        .iter()
        .map(|c| {
            let der = data_encoding::BASE64
                .decode(c.as_bytes())
                .map_err(|_| MdsError::Header)?;
            Certificate::from_der(&der).map_err(|_| MdsError::Header)
        })
        .collect::<Result<Vec<_>, _>>()?;
    // api.md §20.2 (orchestrator decision 2026-11-25): `alg` from a fixed allowlist and matching the
    // leaf's key type; `none`, HS* and anything else are refused before any key is used. Only `x5c`
    // chained to the pinned roots is trusted; `jwk`, `jku` and `x5u` are never read.
    let (key_alg, curve) = chain[0]
        .tbs_certificate()
        .subject_public_key_info()
        .owned_to_ref()
        .algorithm
        .oids()
        .map_err(|_| MdsError::Header)?;
    let key_fits = match header.alg.as_str() {
        "RS256" => key_alg == rfc5912::RSA_ENCRYPTION,
        "ES256" => key_alg == rfc5912::ID_EC_PUBLIC_KEY && curve == Some(rfc5912::SECP_256_R_1),
        "ES384" => key_alg == rfc5912::ID_EC_PUBLIC_KEY && curve == Some(rfc5912::SECP_384_R_1),
        _ => return Err(MdsError::Header),
    };
    if !key_fits {
        return Err(MdsError::Header);
    }
    let roots = roots()?;
    let root_idx = pki::verify_chain(&chain, &roots, at, true).map_err(|_| MdsError::Chain)?;
    // D94 (IP-9 review M2): a chain to the GlobalSign roots isn't enough, any GlobalSign TLS
    // certificate has one; the leaf must be the FIDO MDS signer. Checked before the signature, so a
    // forged BLOB (a huge `no` included) never gets near the cache.
    if !is_mds_signer(&chain[0]) {
        return Err(MdsError::Signer);
    }
    // The exact `header.payload` bytes as received; the payload is parsed only after this.
    let signed = &jwt.as_bytes()[..h.len() + 1 + p.len()];
    let sig = b64url(s)?;
    match header.alg.as_str() {
        "RS256" => pki::verify_signature(
            signed,
            &sig,
            rfc5912::SHA_256_WITH_RSA_ENCRYPTION,
            &chain[0],
        ),
        "ES256" => {
            // JWS carries r ‖ s (RFC 7518 §3.4); X.509 verification takes DER.
            let raw = crypto_glue::ecdsa_p256::EcdsaP256Signature::from_slice(&sig)
                .map_err(|_| MdsError::Signature)?;
            let der = raw.to_der();
            pki::verify_signature(
                signed,
                der.as_bytes(),
                rfc5912::ECDSA_WITH_SHA_256,
                &chain[0],
            )
        }
        _ => {
            // "ES384" (the only one left after the allowlist above).
            let raw = crypto_glue::ecdsa_p384::EcdsaP384Signature::from_slice(&sig)
                .map_err(|_| MdsError::Signature)?;
            let der = raw.to_der();
            pki::verify_signature(
                signed,
                der.as_bytes(),
                rfc5912::ECDSA_WITH_SHA_384,
                &chain[0],
            )
        }
    }
    .map_err(|_| MdsError::Signature)?;
    Ok(SignedBlob {
        root: roots[root_idx].clone(),
        chain,
        payload_json: b64url(p)?,
    })
}

/// Step 3 of api.md §20.2: every certificate of `chain` (leaf first) must have a valid CRL from its
/// issuer (the next certificate, or `root` for the last) in `crls`, and not be listed in it. Returns
/// the CRLs used; [`MdsError::CrlMissing`] names nothing (the caller logs which certificates' URLs it
/// fetched).
pub fn check_crls(
    chain: &[Certificate],
    root: &Certificate,
    crls: &[Crl],
    now: SystemTime,
) -> Result<Vec<Crl>, MdsError> {
    let mut used = Vec::new();
    for (i, cert) in chain.iter().enumerate() {
        let issuer = chain.get(i + 1).unwrap_or(root);
        let Some(crl) = crls.iter().find(|c| c.valid_for(issuer, now).is_ok()) else {
            return Err(MdsError::CrlMissing);
        };
        if crl.lists(cert) {
            return Err(MdsError::Revoked);
        }
        used.push(crl.clone());
    }
    Ok(used)
}

/// The CRL URLs of every certificate in `chain`.
pub fn crl_urls(chain: &[Certificate]) -> Vec<String> {
    let mut v: Vec<String> = chain.iter().flat_map(pki::crl_urls).collect();
    v.dedup();
    v
}

/// A fully verified BLOB, ready to install.
#[derive(Debug, Clone)]
pub struct VerifiedBlob {
    /// The parsed payload.
    pub payload: Payload,
    /// The CRLs used.
    pub crls: Vec<Crl>,
}

/// api.md §20.2 in full for a downloaded or imported BLOB: [`verify_jws`] at `now`, [`check_crls`],
/// `no` strictly above `cached_no`, then the payload.
pub fn verify_blob(
    jwt: &str,
    crls: &[Crl],
    cached_no: Option<u64>,
    now: SystemTime,
) -> Result<VerifiedBlob, MdsError> {
    let signed = verify_jws(jwt, now)?;
    let used = check_crls(&signed.chain, &signed.root, crls, now)?;
    let payload = rules::parse_payload(&signed.payload_json).map_err(|_| MdsError::Malformed)?;
    if let Some(c) = cached_no {
        if payload.no == c {
            return Err(MdsError::Unchanged);
        }
        if payload.no < c {
            return Err(MdsError::Rollback);
        }
    }
    Ok(VerifiedBlob {
        payload,
        crls: used,
    })
}

/// Re-verification of the cached BLOB at load: the JWS and chain as of `verified_at` (when it was
/// accepted), the stored CRLs' signatures and revocation, no freshness and no `no` comparison.
pub fn reverify_cached(
    jwt: &str,
    crls: &[Crl],
    verified_at: SystemTime,
) -> Result<Payload, MdsError> {
    let signed = verify_jws(jwt, verified_at)?;
    check_crls(&signed.chain, &signed.root, crls, verified_at)?;
    rules::parse_payload(&signed.payload_json).map_err(|_| MdsError::Malformed)
}

// ---------------------------------------------------------------------------------------------------
// The data in use

/// The verified metadata in use, and what registrations derive from it.
#[derive(Debug)]
pub struct MdsData {
    /// The payload.
    pub payload: Payload,
    /// The criteria the CA list was built for.
    pub criteria: Criteria,
    /// AAGUID → CA list of the entries that pass §20.1 (`None` if none passes).
    pub ca_list: Option<AttestationCaList>,
}

impl MdsData {
    /// Builds the CA list from the accepted entries only (api.md §20.2).
    pub fn new(payload: Payload, criteria: Criteria) -> Self {
        let mut b = AttestationCaListBuilder::new();
        let mut any = false;
        for e in payload.entries.values() {
            if criteria.judge(e).is_err() {
                continue;
            }
            let aaguid = Uuid::from_bytes(e.aaguid);
            for der in &e.roots {
                if b.insert_device_der(der, aaguid, e.description.clone(), BTreeMap::new())
                    .is_ok()
                {
                    any = true;
                }
            }
        }
        Self {
            payload,
            criteria,
            ca_list: any.then(|| b.build()),
        }
    }

    /// The verdict for `aaguid` (`NotAllowed` when the BLOB has no entry for it).
    pub fn judge(&self, aaguid: &[u8; 16]) -> Result<(Level, &Entry), Refusal> {
        let e = self
            .payload
            .entries
            .get(aaguid)
            .ok_or(Refusal::NotAllowed)?;
        self.criteria.judge(e).map(|l| (l, e))
    }
}

static CURRENT: RwLock<Option<Arc<MdsData>>> = RwLock::new(None);

/// The metadata in use, if any.
pub fn current() -> Option<Arc<MdsData>> {
    CURRENT.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Replaces the metadata in use.
pub fn install(data: Option<MdsData>) {
    *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = data.map(Arc::new);
}

/// `nextUpdate` (`YYYY-MM-DD`) + 30 days is before `now_ms` (api.md §20.2 "Stale data").
pub fn is_stale(next_update: &str, now_ms: i64) -> bool {
    date_ms(next_update).is_some_and(|d| now_ms > d + 30 * 86_400_000)
}

/// `YYYY-MM-DD` → ms since the epoch at 00:00 UTC.
pub fn date_ms(s: &str) -> Option<i64> {
    let mut it = s.trim().splitn(3, '-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: i64 = it.next()?.parse().ok()?;
    let d: i64 = it.next()?.get(..2)?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from civil (H. Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400_000)
}

/// The `/v1/meta` `mds` object (api.md §20.4).
pub fn meta_status(now_ms: i64) -> pvault_core::policy::MdsStatus {
    match current() {
        None => pvault_core::policy::MdsStatus::default(),
        Some(d) => pvault_core::policy::MdsStatus {
            no: Some(d.payload.no),
            next_update: Some(d.payload.next_update.clone()),
            stale: is_stale(&d.payload.next_update, now_ms),
        },
    }
}

impl From<PkiError> for MdsError {
    fn from(e: PkiError) -> Self {
        match e {
            PkiError::Revoked => Self::Revoked,
            PkiError::CrlInvalid => Self::CrlMissing,
            PkiError::Signature => Self::Signature,
            PkiError::Parse | PkiError::Chain => Self::Chain,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_roots_match_their_hashes() {
        for (name, der, hash) in PINNED_ROOTS {
            assert_eq!(pki::cert_sha256(der), hash, "{name}");
        }
        assert!(roots().unwrap().len() >= 2);
    }

    #[test]
    fn dates_and_staleness() {
        assert_eq!(date_ms("1970-01-01"), Some(0));
        assert_eq!(date_ms("2026-12-01"), Some(1_796_083_200_000));
        assert_eq!(date_ms("2026-13-01"), None);
        let next = "2026-12-01";
        assert!(!is_stale(next, 1_796_083_200_000 + 30 * 86_400_000));
        assert!(is_stale(next, 1_796_083_200_000 + 30 * 86_400_000 + 1));
    }

    #[test]
    fn malformed_jws() {
        let now = SystemTime::now();
        assert_eq!(verify_jws("a.b", now).unwrap_err(), MdsError::Malformed);
        assert_eq!(verify_jws("a.b.c.d", now).unwrap_err(), MdsError::Malformed);
        let h = data_encoding::BASE64URL_NOPAD.encode(br#"{"alg":"RS256","x5c":[]}"#);
        assert_eq!(
            verify_jws(&format!("{h}.e30.AA"), now).unwrap_err(),
            MdsError::Header
        );
    }
}
