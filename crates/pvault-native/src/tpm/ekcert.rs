//! Firmware-TPM EK certificates fetched online (crypto §26.11.1, D86).
//!
//! Firmware TPMs (AMD fTPM, Intel PTT) often keep no EK certificate in NV; the vendor serves it. The
//! client builds the URL exactly as tpm2-tools' `tpm2_getekcertificate` does, fetches the
//! certificate, then follows each certificate's AIA "CA Issuers" link up to a self-signed one. Every
//! certificate is public and the server verifies the whole chain against pinned roots, so a wrong or
//! missing certificate only makes the attestation fail. The requests carry no account data.

use sha2::{Digest as _, Sha256};
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::AuthorityInfoAccessSyntax;
use x509_cert::ext::pkix::name::GeneralName;

use super::{EkInfo, TpmError};

/// AMD's EK certificate service (crypto §26.11.1).
pub const AMD_EK_SERVICE: &str = "https://ftpm.amd.com/pki/aia/";
/// Intel's EK certificate service (crypto §26.11.1; untested on hardware, D87).
pub const INTEL_EK_SERVICE: &str = "https://ekop.intel.com/ekcertservice/";
/// The deepest chain followed through AIA.
pub const MAX_CHAIN: usize = 5;
/// The largest certificate accepted from a vendor service.
pub const MAX_CERT_BYTES: usize = 16 * 1024;

/// `id-ad-caIssuers` (RFC 5280 §4.2.2.1).
const CA_ISSUERS: &str = "1.3.6.1.5.5.7.48.2";
/// `id-pe-authorityInfoAccess`.
const AIA: &str = "1.3.6.1.5.5.7.1.1";

/// The vendor URL for this TPM's EK certificate, or `None` for a manufacturer without a service.
///
/// - AMD (`"AMD"`): upper-case hex of the first 16 bytes of `SHA-256(EkInfo::vendor_hash_input)`.
/// - Intel (`"INTC"`): base64url (no padding) of `SHA-256` of the EK public key
///   ([`EkInfo::raw_public_key`]).
pub fn vendor_url(ek: &EkInfo) -> Result<Option<String>, TpmError> {
    match ek.manufacturer.trim_end_matches('\0').trim() {
        "AMD" => {
            let h = Sha256::digest(ek.vendor_hash_input()?);
            let hex: String = h[..16].iter().map(|b| format!("{b:02X}")).collect();
            Ok(Some(format!("{AMD_EK_SERVICE}{hex}")))
        }
        "INTC" => {
            let h = Sha256::digest(ek.raw_public_key()?);
            Ok(Some(format!(
                "{INTEL_EK_SERVICE}{}",
                pvault_core::encoding::encode_b64url(&h)
            )))
        }
        _ => Ok(None),
    }
}

/// Parses a certificate (DER; PEM is accepted too, since Intel's service answers base64 text).
pub fn parse_cert(bytes: &[u8]) -> Result<Vec<u8>, TpmError> {
    if bytes.len() > MAX_CERT_BYTES {
        return Err(TpmError::Malformed("ek certificate size"));
    }
    if Certificate::from_der(bytes).is_ok() {
        return Ok(bytes.to_vec());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| TpmError::Malformed("ek certificate"))?;
    let body: String = text
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect();
    let der = pvault_core::encoding::decode_b64url(&body.replace('+', "-").replace('/', "_"))
        .or_else(|_| {
            pvault_core::encoding::decode_b64url(
                body.trim_end_matches('=')
                    .replace('+', "-")
                    .replace('/', "_")
                    .as_str(),
            )
        })
        .map_err(|_| TpmError::Malformed("ek certificate"))?;
    Certificate::from_der(&der).map_err(|_| TpmError::Malformed("ek certificate"))?;
    Ok(der)
}

/// The certificate's AIA "CA Issuers" URL (`http` or `https`), if any, and whether it is
/// self-signed (issuer = subject), which ends the chain.
pub fn next_link(der: &[u8]) -> Result<(Option<String>, bool), TpmError> {
    let cert = Certificate::from_der(der).map_err(|_| TpmError::Malformed("certificate"))?;
    let tbs = cert.tbs_certificate();
    let self_signed = tbs.issuer() == tbs.subject();
    let mut url = None;
    for ext in tbs.extensions().into_iter().flatten() {
        if ext.extn_id.to_string() != AIA {
            continue;
        }
        let aia = AuthorityInfoAccessSyntax::from_der(ext.extn_value.as_bytes())
            .map_err(|_| TpmError::Malformed("aia"))?;
        for ad in aia.0 {
            if ad.access_method.to_string() != CA_ISSUERS {
                continue;
            }
            if let GeneralName::UniformResourceIdentifier(u) = ad.access_location {
                let u = u.to_string();
                if u.starts_with("https://") || u.starts_with("http://") {
                    url = Some(u);
                    break;
                }
            }
        }
    }
    Ok((url, self_signed))
}

/// The EK certificate's issuer chain to fetch, as a plan the caller drives: given the certificates
/// so far (EK first), the next URL to fetch, or `None` when done (self-signed reached, no AIA link,
/// or [`MAX_CHAIN`]).
pub fn next_fetch(chain: &[Vec<u8>]) -> Result<Option<String>, TpmError> {
    let Some(last) = chain.last() else {
        return Ok(None);
    };
    if chain.len() > MAX_CHAIN {
        return Ok(None);
    }
    let (url, self_signed) = next_link(last)?;
    Ok(if self_signed { None } else { url })
}

/// The EK certificate and its issuers for a TPM without one in NV (module docs): fetches the
/// vendor's certificate, then each AIA issuer up to a self-signed one or [`MAX_CHAIN`]. Returns
/// `(ek_cert, intermediates)` (leaf side first; a self-signed root at the end is left out: the
/// server pins its roots). `Ok(None)`: no vendor service for this manufacturer.
#[cfg(feature = "transport")]
pub async fn fetch_chain(ek: &EkInfo) -> Result<Option<(Vec<u8>, Vec<Vec<u8>>)>, TpmError> {
    let Some(url) = vendor_url(ek)? else {
        return Ok(None);
    };
    let get = |u: String| async move {
        crate::transport::fetch_public(&u, MAX_CERT_BYTES)
            .await
            .map_err(|_| TpmError::Malformed("vendor certificate fetch"))
    };
    let leaf = parse_cert(&get(url).await?)?;
    let intermediates = fetch_issuers(&leaf).await?;
    Ok(Some((leaf, intermediates)))
}

/// The issuers of `leaf` through AIA, up to (not including) a self-signed certificate or
/// [`MAX_CHAIN`], leaf side first.
#[cfg(feature = "transport")]
pub async fn fetch_issuers(leaf: &[u8]) -> Result<Vec<Vec<u8>>, TpmError> {
    let get = |u: String| async move {
        crate::transport::fetch_public(&u, MAX_CERT_BYTES)
            .await
            .map_err(|_| TpmError::Malformed("issuer certificate fetch"))
    };
    let mut chain = vec![leaf.to_vec()];
    while let Some(next) = next_fetch(&chain)? {
        let cert = parse_cert(&get(next).await?)?;
        let (_, self_signed) = next_link(&cert)?;
        if self_signed {
            break;
        }
        chain.push(cert);
    }
    chain.remove(0);
    Ok(chain)
}

/// Re-encodes a parsed certificate (used by tests to build chains).
#[doc(hidden)]
pub fn reencode(der: &[u8]) -> Result<Vec<u8>, TpmError> {
    Certificate::from_der(der)
        .and_then(|c| c.to_der())
        .map_err(|_| TpmError::Malformed("certificate"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tpm::attest::EkAlg;
    use tss_esapi::structures::{
        Public, PublicBuilder, PublicKeyRsa, PublicRsaParametersBuilder, RsaExponent, RsaScheme,
    };
    use tss_esapi::traits::Marshall;

    fn rsa_ek(modulus: Vec<u8>) -> EkInfo {
        use tss_esapi::attributes::ObjectAttributesBuilder;
        use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
        use tss_esapi::interface_types::key_bits::RsaKeyBits;
        let attrs = ObjectAttributesBuilder::new()
            .with_decrypt(true)
            .with_restricted(true)
            .build()
            .unwrap();
        let public: Public = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Rsa)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attrs)
            .with_rsa_parameters(
                PublicRsaParametersBuilder::new_restricted_decryption_key(
                    tss_esapi::structures::SymmetricDefinitionObject::AES_128_CFB,
                    RsaKeyBits::Rsa2048,
                    RsaExponent::default(),
                )
                .build()
                .unwrap(),
            )
            .with_rsa_unique_identifier(PublicKeyRsa::try_from(modulus).unwrap())
            .build()
            .unwrap();
        let _ = RsaScheme::Null;
        EkInfo {
            alg: EkAlg::Rsa2048,
            ek_pub: public.marshall().unwrap(),
            ek_cert: None,
            manufacturer: "AMD".into(),
        }
    }

    #[test]
    fn amd_url_hashes_header_exponent_modulus() {
        let modulus = vec![0xA5u8; 256];
        let ek = rsa_ek(modulus.clone());
        let mut input = vec![0, 0, 0x22, 0x22, 0, 1, 0, 1];
        input.extend_from_slice(&modulus);
        assert_eq!(ek.vendor_hash_input().unwrap(), input);
        let h = Sha256::digest(&input);
        let hex: String = h[..16].iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(
            vendor_url(&ek).unwrap().unwrap(),
            format!("https://ftpm.amd.com/pki/aia/{hex}")
        );
    }

    #[test]
    fn intel_and_others() {
        let mut ek = rsa_ek(vec![7u8; 256]);
        ek.manufacturer = "INTC".into();
        let url = vendor_url(&ek).unwrap().unwrap();
        assert!(url.starts_with(INTEL_EK_SERVICE));
        assert!(!url.contains('='));
        ek.manufacturer = "IBM".into();
        assert_eq!(vendor_url(&ek).unwrap(), None);
    }

    #[test]
    fn junk_is_not_a_certificate() {
        assert!(parse_cert(b"not a cert").is_err());
        assert!(parse_cert(&vec![0u8; MAX_CERT_BYTES + 1]).is_err());
        assert_eq!(next_fetch(&[]).unwrap(), None);
    }
}
