//! TPM 2.0 platform attestation (crypto §26.11, Linux and Windows rows; D84 GAP-ATT-3, D86, D87).
//!
//! Two steps:
//! 1. **Begin** (api row 68, `routes::keyless::attest::tpm_begin`): the client sends its EK certificate, the EK `TPMT_PUBLIC`
//!    and a restricted signing AK's `TPMT_PUBLIC`. The server checks the AK's own attributes first
//!    (a non-restricted key could sign a forged `TPMS_ATTEST`), that the EK certificate's key is the
//!    EK public key, runs `MakeCredential` for a fresh 32-byte secret to the EK with the AK's Name,
//!    and returns the blobs plus a 32-byte attestation challenge (TTL 5 min).
//! 2. **Verify** ([`check_certified`] via `attest::finish`, inside the registering request): the activated secret must match (only
//!    the TPM with that EK, holding that AK, can produce it), each `TPM2_Certify` must be signed by
//!    the AK over `TPMS_ATTEST` with `extraData` = the attestation challenge and the certified Name
//!    = `nameAlg ‖ H(public area)`, the certified key must be a fixed, TPM-generated, non-decrypting
//!    P-256 signing key equal to the key being registered (`userWithAuth` for the approval key), and
//!    the EK certificate must chain to a pinned TPM vendor root (or the EK be on the admin's allowlist,
//!    D84 (a)), with revocation checked where a source answers (D87).

pub mod credential;
pub mod wire;

use wire::{KeyParams, Public, attr};

/// Why TPM evidence was refused (`422 attestation_invalid`, `details.reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmError {
    /// A TPM structure doesn't parse.
    Malformed,
    /// The AK isn't a restricted, fixed, TPM-generated signing key (and not decrypting), or it
    /// has a policy.
    AkAttributes,
    /// The EK isn't a usable restricted decryption key, or its certificate's key differs.
    EkMismatch,
    /// The EK certificate doesn't chain to a pinned vendor root, and the EK isn't allowlisted.
    EkUntrusted,
    /// A certificate of the EK chain is revoked.
    EkRevoked,
    /// The activation secret is wrong, or the activation session is unknown, used or expired.
    Activation,
    /// A certify signature doesn't verify under the AK.
    CertifySignature,
    /// `extraData` isn't the attestation challenge, or the certified Name isn't the public area's.
    CertifyBinding,
    /// The certified key isn't a fixed TPM P-256 signing key, has a policy, or isn't the
    /// registered key.
    KeyAttributes,
}

impl TpmError {
    /// The wire reason.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "tpm_malformed",
            Self::AkAttributes => "tpm_ak_attributes",
            Self::EkMismatch => "tpm_ek_mismatch",
            Self::EkUntrusted => "tpm_ek_untrusted",
            Self::EkRevoked => "tpm_ek_revoked",
            Self::Activation => "tpm_activation",
            Self::CertifySignature => "tpm_certify_signature",
            Self::CertifyBinding => "tpm_certify_binding",
            Self::KeyAttributes => "tpm_key_attributes",
        }
    }
}

impl From<wire::WireError> for TpmError {
    fn from(_: wire::WireError) -> Self {
        Self::Malformed
    }
}

const AK_REQUIRED: u32 = attr::FIXED_TPM
    | attr::FIXED_PARENT
    | attr::SENSITIVE_DATA_ORIGIN
    | attr::RESTRICTED
    | attr::SIGN;
const KEY_REQUIRED: u32 =
    attr::FIXED_TPM | attr::FIXED_PARENT | attr::SENSITIVE_DATA_ORIGIN | attr::SIGN;

/// Audit run 2, D105 (k) (hardening): an AK or a certified key has **no policy**: an empty
/// `authPolicy` and `adminWithPolicy` clear, as every client's template has. The proof that a key
/// lives in the TPM rests on the TPM refusing ADMIN authorisation of an object it doesn't hold
/// (`ActivateCredential`, `Certify`); a public area made to be authorised by a policy alone is
/// refused here as well, whatever a TPM would do with it.
fn has_policy(p: &Public) -> bool {
    p.attributes & attr::ADMIN_WITH_POLICY != 0 || !p.auth_policy.is_empty()
}

/// The AK's own public area (crypto §26.11): `restricted`, `sign`, `fixedTPM`, `fixedParent`,
/// `sensitiveDataOrigin`, not `decrypt`, no policy (`adminWithPolicy` clear, empty `authPolicy`);
/// nameAlg SHA-256; RSA or ECC P-256.
pub fn check_ak(ak_public_area: &[u8]) -> Result<Public, TpmError> {
    let ak = wire::parse_public(ak_public_area)?;
    if ak.attributes & AK_REQUIRED != AK_REQUIRED
        || ak.attributes & attr::DECRYPT != 0
        || has_policy(&ak)
    {
        return Err(TpmError::AkAttributes);
    }
    if ak.name_alg != wire::ALG_SHA256 {
        return Err(TpmError::AkAttributes);
    }
    if let KeyParams::Ecc { curve, .. } = ak.key
        && curve != wire::ECC_NIST_P256
    {
        return Err(TpmError::AkAttributes);
    }
    Ok(ak)
}

/// The EK's public area: a restricted decryption storage key (RSA 2048+ or ECC P-256, SHA-256,
/// AES-CFB), the shape `MakeCredential` needs.
pub fn check_ek(ek_public_area: &[u8]) -> Result<Public, TpmError> {
    let ek = wire::parse_public(ek_public_area)?;
    let need = attr::FIXED_TPM | attr::FIXED_PARENT | attr::RESTRICTED | attr::DECRYPT;
    if ek.attributes & need != need
        || ek.attributes & attr::SIGN != 0
        || ek.name_alg != wire::ALG_SHA256
        || ek.symmetric.aes_bits == 0
    {
        return Err(TpmError::EkMismatch);
    }
    if let KeyParams::Ecc { curve, .. } = ek.key
        && curve != wire::ECC_NIST_P256
    {
        return Err(TpmError::EkMismatch);
    }
    Ok(ek)
}

/// Whether the EK certificate's subject public key equals the EK public area's key.
pub fn ek_cert_matches(cert: &crypto_glue::x509::Certificate, ek: &Public) -> bool {
    use crypto_glue::traits::OwnedToRef;
    let spki = cert
        .tbs_certificate()
        .subject_public_key_info()
        .owned_to_ref();
    match &ek.key {
        KeyParams::Rsa {
            exponent, modulus, ..
        } => {
            let Ok(k) = crypto_glue::rsa::RS256PublicKey::try_from(spki) else {
                return false;
            };
            use crypto_glue::traits::PublicKeyParts;
            let e = if *exponent == 0 { 65_537 } else { *exponent };
            k.n().to_be_bytes_trimmed_vartime().as_ref() == strip_zeros(modulus)
                && k.e().to_be_bytes_trimmed_vartime().as_ref() == strip_zeros(&e.to_be_bytes())
        }
        KeyParams::Ecc { x, y, .. } => {
            let Some(bits) = spki.subject_public_key.as_bytes() else {
                return false;
            };
            let mut sec1 = vec![0x04];
            sec1.extend_from_slice(x);
            sec1.extend_from_slice(y);
            bits == sec1.as_slice()
        }
    }
}

fn strip_zeros(b: &[u8]) -> &[u8] {
    let i = b.iter().position(|x| *x != 0).unwrap_or(b.len());
    &b[i..]
}

/// Checks one `TPM2_Certify` result: the AK signed `certify_info`, which names `public_area` with
/// `extraData` = `challenge`; the certified key is a fixed TPM P-256 signing key with no policy
/// (`adminWithPolicy` clear, empty `authPolicy`) whose point equals `expected_sec1` (65 B);
/// `user_with_auth` additionally requires `userWithAuth` (approval key).
pub fn check_certified(
    ak: &Public,
    public_area: &[u8],
    certify_info: &[u8],
    signature: &[u8],
    challenge: &[u8; 32],
    expected_sec1: &[u8],
    user_with_auth: bool,
) -> Result<(), TpmError> {
    let sig = wire::parse_signature(signature)?;
    verify_ak_signature(ak, certify_info, &sig)?;
    let info = wire::parse_certify(certify_info)?;
    if info.extra_data != challenge {
        return Err(TpmError::CertifyBinding);
    }
    if info.name != wire::name(public_area)? {
        return Err(TpmError::CertifyBinding);
    }
    let key = wire::parse_public(public_area)?;
    let mut need = KEY_REQUIRED;
    if user_with_auth {
        need |= attr::USER_WITH_AUTH;
    }
    if key.attributes & need != need || key.attributes & attr::DECRYPT != 0 || has_policy(&key) {
        return Err(TpmError::KeyAttributes);
    }
    let KeyParams::Ecc { curve, x, y } = &key.key else {
        return Err(TpmError::KeyAttributes);
    };
    if *curve != wire::ECC_NIST_P256 || x.len() != 32 || y.len() != 32 {
        return Err(TpmError::KeyAttributes);
    }
    let mut sec1 = vec![0x04];
    sec1.extend_from_slice(x);
    sec1.extend_from_slice(y);
    if sec1 != expected_sec1 {
        return Err(TpmError::KeyAttributes);
    }
    Ok(())
}

fn verify_ak_signature(ak: &Public, data: &[u8], sig: &wire::Signature) -> Result<(), TpmError> {
    use crypto_glue::traits::Verifier;
    match (&ak.key, sig) {
        (KeyParams::Ecc { x, y, .. }, wire::Signature::Ecdsa { hash, r, s }) => {
            if *hash != wire::ALG_SHA256 || r.len() > 32 || s.len() > 32 {
                return Err(TpmError::CertifySignature);
            }
            let key =
                crypto_glue::ecdsa_p256::from_coords_raw(x, y).ok_or(TpmError::CertifySignature)?;
            let mut rs = [0u8; 64];
            rs[32 - r.len()..32].copy_from_slice(r);
            rs[64 - s.len()..].copy_from_slice(s);
            let sig = crypto_glue::ecdsa_p256::EcdsaP256Signature::from_slice(&rs)
                .map_err(|_| TpmError::CertifySignature)?;
            crypto_glue::ecdsa_p256::EcdsaP256VerifyingKey::from(key)
                .verify(data, &sig)
                .map_err(|_| TpmError::CertifySignature)
        }
        (
            KeyParams::Rsa {
                exponent, modulus, ..
            },
            wire::Signature::RsaSsa { hash, sig },
        ) => {
            use crypto_glue::rsa::{BigUint, RS256PublicKey, RS256Signature, RS256VerifyingKey};
            if *hash != wire::ALG_SHA256 {
                return Err(TpmError::CertifySignature);
            }
            let e = if *exponent == 0 { 65_537 } else { *exponent };
            let key = RS256PublicKey::new(
                BigUint::from_be_slice_vartime(modulus),
                BigUint::from(u64::from(e)),
            )
            .map_err(|_| TpmError::CertifySignature)?;
            let s =
                RS256Signature::try_from(sig.as_slice()).map_err(|_| TpmError::CertifySignature)?;
            RS256VerifyingKey::new(key)
                .verify(data, &s)
                .map_err(|_| TpmError::CertifySignature)
        }
        _ => Err(TpmError::CertifySignature),
    }
}
