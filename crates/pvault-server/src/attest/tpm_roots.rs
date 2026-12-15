//! TPM EK roots (crypto §26.11, §26.11.1; D86): the root certificates of Microsoft's signed
//! `TrustedTpm.cab` (vendored with their SHA-256 in `tpm_roots/README.md`, refreshed with server
//! releases), plus AMD's `AMDTPM` root fetched from AMD (not in the cab; pinned by fingerprint), and
//! the cab's AMD and Intel intermediates as a pool for chains whose client sent fewer intermediates.
//!
//! The EK chain check ([`verify_ek_chain`]) is RFC 5280 path building reduced to what EK certificates
//! need: each certificate is signed by the next (or by a pool intermediate, or a pinned root) with
//! matching names; issuers are CAs with `keyCertSign`; the EK certificate isn't a CA. Validity dates
//! are not enforced: EK certificates are factory certificates that may be expired (as for Android,
//! crypto §26.11.1). `crypto-glue`'s `X509Store` isn't used here because it requires
//! `digitalSignature` on the leaf, which an EK certificate (`keyEncipherment` / `keyAgreement`) lacks.

use std::sync::OnceLock;
use std::time::SystemTime;

use crypto_glue::traits::EncodeDer;
use crypto_glue::x509::{BasicConstraints, Certificate, KeyUsage};

use crate::pki;

include!("tpm_roots/list.rs");

/// SHA-256 of AMD's `AMDTPM` root (crypto §26.11.1; fetched from AMD over HTTPS on 2026-11-25).
pub const AMDTPM_SHA256: &str = "67bd2472a546751caca5f358a78f80727531671338960a9bcfdfbe6a34d0c6a1";

/// The pinned roots, parsed (hash-checked: a vendored file that doesn't match its listed hash is
/// dropped and logged).
pub fn roots() -> Vec<Certificate> {
    static R: OnceLock<Vec<Certificate>> = OnceLock::new();
    let mut v = R.get_or_init(|| parse_list(ROOTS)).clone();
    #[cfg(feature = "test-support")]
    v.extend(
        TEST_ROOTS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(|d| pki::parse_cert(d).ok()),
    );
    v.dedup();
    v
}

fn pool() -> &'static [Certificate] {
    static P: OnceLock<Vec<Certificate>> = OnceLock::new();
    P.get_or_init(|| parse_list(INTERMEDIATES))
}

fn parse_list(list: &[(&str, &[u8], &str)]) -> Vec<Certificate> {
    list.iter()
        .filter_map(|(name, der, hash)| {
            let h: String = pki::cert_sha256(der)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if h != *hash {
                tracing::error!(
                    file = name,
                    "vendored TPM certificate doesn't match its hash; dropped"
                );
                return None;
            }
            pki::parse_cert(der).ok()
        })
        .collect()
}

#[cfg(feature = "test-support")]
static TEST_ROOTS: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

/// **Test-only**: also trust `der` as a TPM EK root.
#[cfg(feature = "test-support")]
pub fn trust_test_root(der: &[u8]) {
    TEST_ROOTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(der.to_vec());
}

/// The chain doesn't build to a pinned root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Untrusted;

fn signed_by(c: &Certificate, issuer: &Certificate) -> bool {
    if c.tbs_certificate().issuer() != issuer.tbs_certificate().subject() {
        return false;
    }
    let Ok(tbs) = c.tbs_certificate().to_der() else {
        return false;
    };
    let Some(sig) = c.signature().as_bytes() else {
        return false;
    };
    pki::verify_signature(&tbs, sig, pki::cert_sig_alg(c), issuer).is_ok()
}

fn is_ca(c: &Certificate) -> bool {
    let bc =
        matches!(c.tbs_certificate().get_extension::<BasicConstraints>(), Ok(Some((_, b))) if b.ca);
    let ku = match c.tbs_certificate().get_extension::<KeyUsage>() {
        Ok(Some((_, k))) => k.key_cert_sign(),
        Ok(None) => true,
        Err(_) => false,
    };
    bc && ku
}

/// Builds and checks the chain: `given[0]` is the EK certificate, the rest the client's
/// intermediates (in any order; unused ones are ignored). Returns the verified path (EK certificate
/// first, every intermediate actually used, from the client or the vendored pool) and the pinned
/// root it ends at. Revocation is checked on exactly this path (D87; review 2026-11-26), never on
/// certificates the client sent that aren't on it.
pub fn verify_ek_chain(
    given: &[Certificate],
    roots: &[Certificate],
    _now: SystemTime,
) -> Result<(Vec<Certificate>, Certificate), Untrusted> {
    let leaf = given.first().ok_or(Untrusted)?;
    if matches!(leaf.tbs_certificate().get_extension::<BasicConstraints>(), Ok(Some((_, b))) if b.ca)
    {
        return Err(Untrusted);
    }
    let mut current = leaf.clone();
    let mut path = vec![leaf.clone()];
    for _ in 0..6 {
        if let Some(r) = roots.iter().find(|r| signed_by(&current, r)) {
            return Ok((path, r.clone()));
        }
        let next = given[1..]
            .iter()
            .chain(pool().iter())
            .find(|i| is_ca(i) && signed_by(&current, i))
            .cloned()
            .ok_or(Untrusted)?;
        path.push(next.clone());
        current = next;
    }
    Err(Untrusted)
}
