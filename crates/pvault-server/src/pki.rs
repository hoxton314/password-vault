//! X.509 helpers shared by the FIDO metadata chain (api.md §20.2) and the TPM EK chains (crypto
//! §26.11): parsing, chain checks against pinned roots, CRL checks (RFC 5280 §6.3, simplified to
//! complete CRLs from the certificates' own distribution points), and signature verification.
//!
//! No new primitive: chains use `crypto-glue`'s `X509Store` (the code `webauthn-rs-core` verifies
//! attestation chains with), signatures `crypto-glue`'s RSA PKCS#1 v1.5 (SHA-256/384) and ECDSA
//! (P-256/P-384) verifiers, chosen by the algorithm identifier the certificate or CRL states.

use std::time::{Duration, SystemTime};

use crypto_glue::ecdsa_p256::{EcdsaP256DerSignature, EcdsaP256PublicKey, EcdsaP256VerifyingKey};
use crypto_glue::ecdsa_p384::{EcdsaP384DerSignature, EcdsaP384PublicKey, EcdsaP384VerifyingKey};
use crypto_glue::rsa::{RS256PublicKey, RS256Signature, RS256VerifyingKey, RS384VerifyingKey};
use crypto_glue::traits::{DecodeDer, EncodeDer, OwnedToRef, Verifier};
use crypto_glue::x509::oiddb::rfc5912;
use crypto_glue::x509::{
    AlgorithmIdentifier, AuthorityInfoAccessSyntax, Certificate, CrlDistributionPoints,
    DistributionPointName, GeneralName, ObjectIdentifier, X509Store,
};
use sha2::{Digest, Sha256};
use x509_cert::crl::CertificateList;

/// Why a certificate, chain or CRL was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkiError {
    /// Not valid DER for the type.
    Parse,
    /// The chain doesn't verify to a pinned root (the crate's reason is logged at debug).
    Chain,
    /// A signature didn't verify, or its algorithm isn't supported.
    Signature,
    /// A CRL isn't from the certificate's issuer, or is outside its validity.
    CrlInvalid,
    /// The certificate is listed as revoked.
    Revoked,
}

/// Parses a DER certificate.
pub fn parse_cert(der: &[u8]) -> Result<Certificate, PkiError> {
    Certificate::from_der(der).map_err(|_| PkiError::Parse)
}

/// SHA-256 of a certificate's DER (root pinning).
pub fn cert_sha256(der: &[u8]) -> [u8; 32] {
    Sha256::digest(der).into()
}

/// Verifies `chain` (leaf first, then intermediates towards the root, as in a JWS `x5c`) against
/// `roots` at `now`; returns the index in `roots` of the root that signed it.
pub fn verify_chain(
    chain: &[Certificate],
    roots: &[Certificate],
    now: SystemTime,
    leaf_basic_constraints_required: bool,
) -> Result<usize, PkiError> {
    let (leaf, rest) = chain.split_first().ok_or(PkiError::Chain)?;
    let mut store = X509Store::new(roots);
    store.leaf_basic_constraints_required(leaf_basic_constraints_required);
    let root = store.verify(leaf, rest, now).map_err(|e| {
        tracing::debug!(error = ?e, "certificate chain refused");
        PkiError::Chain
    })?;
    roots.iter().position(|r| r == root).ok_or(PkiError::Chain)
}

/// Verifies `signature` (as an X.509 `BIT STRING` holds it: DER for ECDSA) over `data` under the
/// public key of `signer`, with the algorithm `alg` (sha256/384WithRSAEncryption,
/// ecdsa-with-SHA256/384).
pub fn verify_signature(
    data: &[u8],
    signature: &[u8],
    alg: ObjectIdentifier,
    signer: &Certificate,
) -> Result<(), PkiError> {
    let spki = signer
        .tbs_certificate()
        .subject_public_key_info()
        .owned_to_ref();
    let (key_alg, curve) = spki.algorithm.oids().map_err(|_| PkiError::Signature)?;
    let ok = match (alg, key_alg, curve) {
        (rfc5912::SHA_256_WITH_RSA_ENCRYPTION, rfc5912::RSA_ENCRYPTION, _) => {
            let key = RS256PublicKey::try_from(spki).map_err(|_| PkiError::Signature)?;
            let sig = RS256Signature::try_from(signature).map_err(|_| PkiError::Signature)?;
            RS256VerifyingKey::new(key).verify(data, &sig).is_ok()
        }
        (rfc5912::SHA_384_WITH_RSA_ENCRYPTION, rfc5912::RSA_ENCRYPTION, _) => {
            let key = RS256PublicKey::try_from(spki).map_err(|_| PkiError::Signature)?;
            let sig = RS256Signature::try_from(signature).map_err(|_| PkiError::Signature)?;
            RS384VerifyingKey::new(key).verify(data, &sig).is_ok()
        }
        (rfc5912::ECDSA_WITH_SHA_256, rfc5912::ID_EC_PUBLIC_KEY, Some(rfc5912::SECP_256_R_1)) => {
            let key = EcdsaP256PublicKey::try_from(spki).map_err(|_| PkiError::Signature)?;
            let sig =
                EcdsaP256DerSignature::try_from(signature).map_err(|_| PkiError::Signature)?;
            EcdsaP256VerifyingKey::from(key).verify(data, &sig).is_ok()
        }
        (rfc5912::ECDSA_WITH_SHA_384, rfc5912::ID_EC_PUBLIC_KEY, Some(rfc5912::SECP_384_R_1)) => {
            let key = EcdsaP384PublicKey::try_from(spki).map_err(|_| PkiError::Signature)?;
            let sig =
                EcdsaP384DerSignature::try_from(signature).map_err(|_| PkiError::Signature)?;
            EcdsaP384VerifyingKey::from(key).verify(data, &sig).is_ok()
        }
        _ => false,
    };
    if ok { Ok(()) } else { Err(PkiError::Signature) }
}

fn alg_oid(a: &AlgorithmIdentifier<crypto_glue::der::Any>) -> ObjectIdentifier {
    a.oid
}

/// A parsed CRL with the facts the checks need.
#[derive(Debug, Clone)]
pub struct Crl {
    /// The DER as fetched (stored in `mds_cache.crls`).
    pub der: Vec<u8>,
    list: CertificateList,
}

impl Crl {
    /// Parses a DER CRL.
    pub fn parse(der: &[u8]) -> Result<Self, PkiError> {
        let list = CertificateList::from_der(der).map_err(|_| PkiError::Parse)?;
        Ok(Self {
            der: der.to_vec(),
            list,
        })
    }

    /// `thisUpdate`, as seconds since the epoch.
    pub fn this_update_s(&self) -> u64 {
        self.list
            .tbs_cert_list
            .this_update
            .to_unix_duration()
            .as_secs()
    }

    /// `nextUpdate`, as seconds since the epoch (`None` if absent).
    pub fn next_update_s(&self) -> Option<u64> {
        self.list
            .tbs_cert_list
            .next_update
            .map(|t| t.to_unix_duration().as_secs())
    }

    /// Whether this CRL is signed by `issuer` (same name, signature verifies) and current at `now`
    /// (`thisUpdate ≤ now ≤ nextUpdate`; a CRL without `nextUpdate` is not accepted).
    pub fn valid_for(&self, issuer: &Certificate, now: SystemTime) -> Result<(), PkiError> {
        let tbs = &self.list.tbs_cert_list;
        if tbs.issuer != *issuer.tbs_certificate().subject() {
            return Err(PkiError::CrlInvalid);
        }
        let data = tbs.to_der().map_err(|_| PkiError::Parse)?;
        let sig = self.list.signature.as_bytes().ok_or(PkiError::Signature)?;
        verify_signature(&data, sig, self.list.signature_algorithm.oid, issuer)?;
        let now_s = unix_s(now);
        let next = self.next_update_s().ok_or(PkiError::CrlInvalid)?;
        if now_s < self.this_update_s() || now_s > next {
            return Err(PkiError::CrlInvalid);
        }
        Ok(())
    }

    /// Whether `cert` (issued by this CRL's issuer) is listed.
    pub fn lists(&self, cert: &Certificate) -> bool {
        let serial = cert.tbs_certificate().serial_number();
        self.list
            .tbs_cert_list
            .revoked_certificates
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|r| r.serial_number.as_bytes() == serial.as_bytes())
    }
}

/// Seconds since the epoch (0 before it).
pub fn unix_s(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

/// `SystemTime` of server-clock milliseconds.
pub fn system_time(ms: i64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_millis(u64::try_from(ms).unwrap_or(0))
}

/// The `http://` / `https://` URIs of a certificate's CRL distribution points (full names only).
pub fn crl_urls(cert: &Certificate) -> Vec<String> {
    let Ok(Some((_, dps))) = cert
        .tbs_certificate()
        .get_extension::<CrlDistributionPoints>()
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for dp in dps.0 {
        if let Some(DistributionPointName::FullName(names)) = dp.distribution_point {
            for n in names {
                if let GeneralName::UniformResourceIdentifier(u) = n {
                    let s = u.as_str();
                    if s.starts_with("http://") || s.starts_with("https://") {
                        out.push(s.to_owned());
                    }
                }
            }
        }
    }
    out
}

/// The URIs of an AIA access method (`id-ad-ocsp` or `id-ad-caIssuers`).
pub fn aia_urls(cert: &Certificate, method: ObjectIdentifier) -> Vec<String> {
    let Ok(Some((_, aia))) = cert
        .tbs_certificate()
        .get_extension::<AuthorityInfoAccessSyntax>()
    else {
        return Vec::new();
    };
    aia.0
        .iter()
        .filter(|a| a.access_method == method)
        .filter_map(|a| match &a.access_location {
            GeneralName::UniformResourceIdentifier(u) => Some(u.as_str().to_owned()),
            _ => None,
        })
        .collect()
}

/// `id-ad-ocsp` (RFC 5280 §4.2.2.1).
pub const ID_AD_OCSP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1");
/// `id-ad-caIssuers` (RFC 5280 §4.2.2.1).
pub const ID_AD_CA_ISSUERS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.2");

/// The signature algorithm a certificate was signed with.
pub fn cert_sig_alg(cert: &Certificate) -> ObjectIdentifier {
    alg_oid(cert.signature_algorithm())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unparsable_inputs() {
        assert_eq!(parse_cert(b"nope").unwrap_err(), PkiError::Parse);
        assert_eq!(Crl::parse(b"nope").unwrap_err(), PkiError::Parse);
        assert_eq!(unix_s(system_time(1_500)), 1);
    }
}
