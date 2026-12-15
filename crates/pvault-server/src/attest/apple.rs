//! Apple App Attest (crypto §26.11 iOS row; D84 GAP-ATT-1/2, D85). Apple's procedure
//! ("Validating apps that connect to your server", attestation and assertion objects):
//!
//! Attestation (enrolment): CBOR `{fmt: "apple-appattest", attStmt: {x5c, receipt}, authData}`;
//! `x5c` chains to the pinned Apple App Attestation Root CA; the credential certificate's extension
//! 1.2.840.113635.100.8.2 holds `nonce = SHA-256(authData ‖ clientDataHash)`; key id =
//! `SHA-256(credCert public key point)`; `authData.rpIdHash = SHA-256("<TeamID>.<bundle id>")`;
//! counter 0; aaguid production (`appattest` + 7 × 0x00), or development (`appattestdevelop`) only with
//! `[policy.attestation] apple_development`; `credentialId` = key id. `clientDataHash` binds the
//! app's two Secure Enclave keys (`pvault_core::device::app_attest_client_data_hash`).
//!
//! Assertion (later key changes): CBOR `{signature, authenticatorData}`; ECDSA P-256 over
//! `SHA-256(authenticatorData ‖ clientDataHash)` (the signature signs that digest's SHA-256 again:
//! Apple's `nonce` input is the digest) under the stored App Attest public key; rpIdHash as above;
//! the counter strictly greater than the stored one.

use std::time::SystemTime;

use crypto_glue::traits::{EncodeDer, OwnedToRef};
use crypto_glue::x509::{Certificate, ObjectIdentifier};
use sha2::{Digest, Sha256};

use super::derlite::{Der, Tag};
use crate::pki;

/// The pinned Apple App Attestation Root CA (DER), SHA-256
/// `1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932` (see `roots/README.md`).
pub const APPLE_ROOT_DER: &[u8] = include_bytes!("roots/apple-app-attestation-root-ca.der");
/// Its pinned SHA-256.
pub const APPLE_ROOT_SHA256: &str =
    "1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932";

const NONCE_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113635.100.8.2");
const AAGUID_PROD: &[u8; 16] = b"appattest\0\0\0\0\0\0\0";
const AAGUID_DEV: &[u8; 16] = b"appattestdevelop";

/// Why App Attest evidence was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppleError {
    /// CBOR, certificate or extension malformed.
    Malformed,
    /// Chain to the Apple root.
    Chain,
    /// The nonce doesn't bind authData and the clientDataHash.
    Nonce,
    /// Key id mismatch.
    KeyId,
    /// rpIdHash isn't the configured app's (or no app is configured).
    App,
    /// Counter, aaguid or environment.
    AuthData,
    /// An assertion's signature.
    Signature,
}

impl AppleError {
    /// The wire reason.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "appattest_malformed",
            Self::Chain => "appattest_chain",
            Self::Nonce => "appattest_nonce",
            Self::KeyId => "appattest_key_id",
            Self::App => "appattest_app",
            Self::AuthData => "appattest_auth_data",
            Self::Signature => "appattest_signature",
        }
    }
}

/// A verified attestation: what the device row keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested {
    /// The App Attest key id.
    pub key_id: Vec<u8>,
    /// The App Attest public key (65 B SEC1), for later assertions.
    pub public_key: Vec<u8>,
    /// The counter (0).
    pub counter: u32,
}

struct AuthData<'a> {
    rp_id_hash: &'a [u8],
    counter: u32,
    aaguid: Option<&'a [u8]>,
    credential_id: Option<&'a [u8]>,
}

fn parse_auth_data(b: &[u8]) -> Result<AuthData<'_>, AppleError> {
    if b.len() < 37 {
        return Err(AppleError::Malformed);
    }
    let flags = b[32];
    let counter = u32::from_be_bytes([b[33], b[34], b[35], b[36]]);
    let (aaguid, credential_id) = if flags & 0x40 != 0 {
        if b.len() < 55 {
            return Err(AppleError::Malformed);
        }
        let n = usize::from(u16::from_be_bytes([b[53], b[54]]));
        let id = b.get(55..55 + n).ok_or(AppleError::Malformed)?;
        (Some(&b[37..53]), Some(id))
    } else {
        (None, None)
    };
    Ok(AuthData {
        rp_id_hash: &b[..32],
        counter,
        aaguid,
        credential_id,
    })
}

fn cbor_map(b: &[u8]) -> Result<Vec<(ciborium::Value, ciborium::Value)>, AppleError> {
    let v: ciborium::Value = ciborium::from_reader(b).map_err(|_| AppleError::Malformed)?;
    v.into_map().map_err(|_| AppleError::Malformed)
}

fn field<'a>(m: &'a [(ciborium::Value, ciborium::Value)], k: &str) -> Option<&'a ciborium::Value> {
    m.iter()
        .find(|(a, _)| a.as_text() == Some(k))
        .map(|(_, v)| v)
}

/// Verifies an attestation object for `app_ids` (`"<TeamID>.<bundle id>"` strings this server
/// accepts) and `client_data_hash`.
pub fn verify_attestation(
    attestation: &[u8],
    key_id: &[u8],
    client_data_hash: &[u8; 32],
    app_ids: &[String],
    allow_development: bool,
    now: SystemTime,
) -> Result<Attested, AppleError> {
    let m = cbor_map(attestation)?;
    if field(&m, "fmt").and_then(|v| v.as_text()) != Some("apple-appattest") {
        return Err(AppleError::Malformed);
    }
    let st = field(&m, "attStmt")
        .and_then(|v| v.as_map())
        .ok_or(AppleError::Malformed)?;
    let x5c: Vec<Vec<u8>> = field(st, "x5c")
        .and_then(|v| v.as_array())
        .ok_or(AppleError::Malformed)?
        .iter()
        .map(|c| c.as_bytes().cloned().ok_or(AppleError::Malformed))
        .collect::<Result<_, _>>()?;
    let auth_data = field(&m, "authData")
        .and_then(|v| v.as_bytes())
        .ok_or(AppleError::Malformed)?;
    let chain: Vec<Certificate> = x5c
        .iter()
        .map(|d| pki::parse_cert(d).map_err(|_| AppleError::Malformed))
        .collect::<Result<_, _>>()?;
    let root = pki::parse_cert(APPLE_ROOT_DER).map_err(|_| AppleError::Chain)?;
    let mut roots = vec![root];
    roots.extend(test_roots());
    pki::verify_chain(&chain, &roots, now, false).map_err(|_| AppleError::Chain)?;
    // Nonce.
    let mut h = Sha256::new();
    h.update(auth_data);
    h.update(client_data_hash);
    let nonce: [u8; 32] = h.finalize().into();
    let ext = chain[0]
        .tbs_certificate()
        .extensions()
        .and_then(|e| e.iter().find(|x| x.extn_id == NONCE_OID))
        .ok_or(AppleError::Nonce)?;
    // SEQUENCE { [1] EXPLICIT OCTET STRING nonce }
    let mut d = Der::new(ext.extn_value.as_bytes());
    let seq = d.expect(Tag::SEQUENCE).map_err(|_| AppleError::Nonce)?;
    let mut s = Der::new(seq);
    let inner = s.expect(Tag::ctx(1)).map_err(|_| AppleError::Nonce)?;
    let got = Der::new(inner)
        .expect(Tag::OCTET_STRING)
        .map_err(|_| AppleError::Nonce)?;
    if got != nonce {
        return Err(AppleError::Nonce);
    }
    // Key id = SHA-256 of the credential public key point.
    let spki = chain[0]
        .tbs_certificate()
        .subject_public_key_info()
        .owned_to_ref();
    let point = spki
        .subject_public_key
        .as_bytes()
        .ok_or(AppleError::Malformed)?
        .to_vec();
    if point.len() != 65 || Sha256::digest(&point).as_slice() != key_id {
        return Err(AppleError::KeyId);
    }
    let ad = parse_auth_data(auth_data)?;
    if !app_ids
        .iter()
        .any(|a| Sha256::digest(a.as_bytes()).as_slice() == ad.rp_id_hash)
    {
        return Err(AppleError::App);
    }
    if ad.counter != 0 {
        return Err(AppleError::AuthData);
    }
    match ad.aaguid {
        Some(a) if a == AAGUID_PROD => {}
        Some(a) if a == AAGUID_DEV && allow_development => {}
        _ => return Err(AppleError::AuthData),
    }
    if ad.credential_id != Some(key_id) {
        return Err(AppleError::KeyId);
    }
    let _ = chain[0].to_der();
    Ok(Attested {
        key_id: key_id.to_vec(),
        public_key: point,
        counter: 0,
    })
}

/// Verifies an assertion with the stored key and counter; returns the new counter.
pub fn verify_assertion(
    assertion: &[u8],
    public_key: &[u8],
    stored_counter: u32,
    client_data_hash: &[u8; 32],
    app_ids: &[String],
) -> Result<u32, AppleError> {
    use crypto_glue::traits::Verifier;
    let m = cbor_map(assertion)?;
    let sig = field(&m, "signature")
        .and_then(|v| v.as_bytes())
        .ok_or(AppleError::Malformed)?;
    let auth_data = field(&m, "authenticatorData")
        .and_then(|v| v.as_bytes())
        .ok_or(AppleError::Malformed)?;
    let mut h = Sha256::new();
    h.update(auth_data);
    h.update(client_data_hash);
    let nonce: [u8; 32] = h.finalize().into();
    if public_key.len() != 65 {
        return Err(AppleError::Malformed);
    }
    let key = crypto_glue::ecdsa_p256::from_coords_raw(&public_key[1..33], &public_key[33..])
        .ok_or(AppleError::Malformed)?;
    let s = crypto_glue::ecdsa_p256::EcdsaP256DerSignature::try_from(sig.as_slice())
        .map_err(|_| AppleError::Signature)?;
    crypto_glue::ecdsa_p256::EcdsaP256VerifyingKey::from(key)
        .verify(&nonce, &s)
        .map_err(|_| AppleError::Signature)?;
    let ad = parse_auth_data(auth_data)?;
    if !app_ids
        .iter()
        .any(|a| Sha256::digest(a.as_bytes()).as_slice() == ad.rp_id_hash)
    {
        return Err(AppleError::App);
    }
    if ad.counter <= stored_counter {
        return Err(AppleError::AuthData);
    }
    Ok(ad.counter)
}

#[cfg(feature = "test-support")]
static TEST_ROOTS: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

/// **Test-only**: also trust `der` as an App Attest root.
#[cfg(feature = "test-support")]
pub fn trust_test_root(der: &[u8]) {
    TEST_ROOTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(der.to_vec());
}

fn test_roots() -> Vec<Certificate> {
    #[cfg(feature = "test-support")]
    {
        TEST_ROOTS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(|d| pki::parse_cert(d).ok())
            .collect()
    }
    #[cfg(not(feature = "test-support"))]
    Vec::new()
}
