//! TPM platform attestation evidence (crypto §26.11, Linux row; api.md §19 row 68).
//!
//! What the client does, in order:
//! 1. [`read_ek`]: the endorsement key (the TCG default template, ECC P-256 when an ECC EK
//!    certificate is in NV, else RSA 2048) and its certificate from NV, if the TPM keeps one. Firmware
//!    TPMs often don't; then the caller fetches it from the vendor (§26.11.1, [`super::ekcert`]).
//! 2. [`AttestationKey::create`]: a fresh restricted signing AK (ECDSA P-256) under the EK, the
//!    template of `tss_esapi::abstraction::ak` (keylime, go-attestation). The AK is used for one
//!    attestation and then thrown away; nothing is stored.
//! 3. Row 68 (`POST /v1/attestation/tpm/begin`) with the EK, its certificate and the AK's public area;
//!    the server answers with `MakeCredential` output bound to the AK's name.
//! 4. [`AttestationKey::activate`]: `TPM2_ActivateCredential` proves the AK lives in the same TPM as
//!    the EK (only that TPM can decrypt the seed). The secret goes back in the evidence.
//! 5. After activation the EK is flushed (a TPM without a resource manager has few slots).
//!    [`AttestationKey::certify_device_key`] / [`AttestationKey::certify_approval_key`]:
//!    `TPM2_Certify` of each registered key by the AK, `qualifyingData` = row 68's challenge. The
//!    approval key's certify needs its PIN (its admin role is its auth value).
//!
//! The server verifies everything (crypto §26.11); none of this is trusted locally.

use pvault_core::client::TpmCertified;
use tss_esapi::Context;
use tss_esapi::abstraction::{AsymmetricAlgorithmSelection, ek};
use tss_esapi::attributes::ObjectAttributesBuilder;
use tss_esapi::constants::SessionType;
use tss_esapi::handles::{AuthHandle, KeyHandle, ObjectHandle, SessionHandle};
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::{
    Data, Digest, EccPoint, EccScheme, EncryptedSecret, HashScheme, IdObject,
    KeyDerivationFunctionScheme, Public, PublicBuilder, PublicEccParametersBuilder,
    SignatureScheme, SymmetricDefinition, SymmetricDefinitionObject,
};
use tss_esapi::traits::{Marshall, UnMarshall};

use super::approval::{TpmApprovalKey, ecc_point};
use super::{
    BlobKind, TpmError, TpmTarget, UnlockPin, check_srk, create_srk, decode_blob, load_error,
    salted_session,
};

/// Which EK the TPM uses for this attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EkAlg {
    /// RSA 2048 (TCG template L-1).
    Rsa2048,
    /// ECC NIST P-256 (TCG template L-2).
    EccP256,
}

impl EkAlg {
    fn selection(self) -> AsymmetricAlgorithmSelection {
        match self {
            Self::Rsa2048 => AsymmetricAlgorithmSelection::Rsa(RsaKeyBits::Rsa2048),
            Self::EccP256 => AsymmetricAlgorithmSelection::Ecc(EccCurve::NistP256),
        }
    }
}

/// The EK's public part and, if the TPM keeps one in NV, its certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EkInfo {
    /// The algorithm chosen.
    pub alg: EkAlg,
    /// The EK's `TPMT_PUBLIC`, marshalled (row 68's `ek_pub`).
    pub ek_pub: Vec<u8>,
    /// The EK certificate (DER) from NV 0x01C0000A (ECC) or 0x01C00002 (RSA); `None` when absent.
    pub ek_cert: Option<Vec<u8>>,
    /// `TPM_PT_MANUFACTURER` as text (`"AMD"`, `"INTC"`, …), for the vendor fetch.
    pub manufacturer: String,
}

impl EkInfo {
    /// The bytes the vendor EK services hash (crypto §26.11.1, as tpm2-tools): RSA
    /// `00 00 22 22 ‖ exponent (4 B, 65537 when the template's is 0) ‖ modulus`; ECC
    /// `00 00 44 44 ‖ x ‖ y`. Used by [`super::ekcert::vendor_url`].
    pub fn vendor_hash_input(&self) -> Result<Vec<u8>, TpmError> {
        let public =
            Public::unmarshall(&self.ek_pub).map_err(|_| TpmError::Malformed("ek public"))?;
        match public {
            Public::Rsa {
                parameters, unique, ..
            } => {
                let e = match parameters.exponent().value() {
                    0 => 65537u32,
                    e => e,
                };
                let mut v = vec![0, 0, 0x22, 0x22];
                v.extend_from_slice(&e.to_be_bytes());
                v.extend_from_slice(unique.value());
                Ok(v)
            }
            Public::Ecc { unique, .. } => {
                let p = ecc_point(&unique)?;
                let mut v = vec![0, 0, 0x44, 0x44];
                v.extend_from_slice(&p[1..]);
                Ok(v)
            }
            _ => Err(TpmError::Malformed("ek public")),
        }
    }

    /// The EK's raw public key bytes for Intel's service: the RSA modulus, or ECC `x ‖ y`.
    pub fn raw_public_key(&self) -> Result<Vec<u8>, TpmError> {
        let public =
            Public::unmarshall(&self.ek_pub).map_err(|_| TpmError::Malformed("ek public"))?;
        match public {
            Public::Rsa { unique, .. } => Ok(unique.value().to_vec()),
            Public::Ecc { unique, .. } => Ok(ecc_point(&unique)?[1..].to_vec()),
            _ => Err(TpmError::Malformed("ek public")),
        }
    }
}

fn nv_cert(ctx: &mut Context, alg: EkAlg) -> Option<Vec<u8>> {
    ek::retrieve_ek_pubcert(ctx, alg.selection())
        .ok()
        .filter(|c| !c.is_empty())
}

fn ek_public(ctx: &mut Context, alg: EkAlg) -> Result<(KeyHandle, Public), TpmError> {
    let handle = ek::create_ek_object_2(ctx, alg.selection(), None)
        .map_err(|e| TpmError::tss("create_ek", e))?;
    match ctx.read_public(handle) {
        Ok((public, _, _)) => Ok((handle, public)),
        Err(e) => {
            let _ = ctx.flush_context(handle.into());
            Err(TpmError::tss("read_public", e))
        }
    }
}

/// Picks the EK: ECC when its certificate is in NV, else RSA (with its NV certificate if any). A
/// firmware TPM with neither gets the RSA EK, the one AMD's and Intel's services certify.
fn choose_ek(ctx: &mut Context) -> (EkAlg, Option<Vec<u8>>) {
    if let Some(c) = nv_cert(ctx, EkAlg::EccP256) {
        return (EkAlg::EccP256, Some(c));
    }
    (EkAlg::Rsa2048, nv_cert(ctx, EkAlg::Rsa2048))
}

/// Reads the EK (module docs, step 1). Needs no owner or endorsement auth (the defaults).
pub fn read_ek(target: &TpmTarget) -> Result<EkInfo, TpmError> {
    let info = super::probe(target)?;
    let mut ctx = target.open()?;
    let (alg, ek_cert) = choose_ek(&mut ctx);
    let (handle, public) = ek_public(&mut ctx, alg)?;
    let _ = ctx.flush_context(handle.into());
    Ok(EkInfo {
        alg,
        ek_pub: public
            .marshall()
            .map_err(|e| TpmError::tss("marshall", e))?,
        ek_cert,
        manufacturer: info.manufacturer,
    })
}

/// The marshalled parts of one `TPM2_Certify`.
pub type TpmCertifyOut = TpmCertified;

/// A one-use AK under the EK, on its own TPM connection (module docs).
pub struct AttestationKey {
    ctx: Context,
    ek: Option<KeyHandle>,
    ak: KeyHandle,
    ak_public: Public,
}

impl core::fmt::Debug for AttestationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AttestationKey").finish_non_exhaustive()
    }
}

impl Drop for AttestationKey {
    fn drop(&mut self) {
        let _ = self.ctx.flush_context(self.ak.into());
        if let Some(ek) = self.ek.take() {
            let _ = self.ctx.flush_context(ek.into());
        }
    }
}

/// The AK's template: a restricted ECDSA P-256 / SHA-256 signing key fixed to this TPM and this EK
/// (what `tss_esapi::abstraction::ak` makes).
///
/// Created and loaded here rather than with that module's `create_ak_2` / `load_ak`: those encrypt
/// the parameters in a session with neither salt nor bind, whose key anyone who sees the bus can
/// compute, so it protects nothing (the AK's private part is wrapped by the EK anyway), and on
/// swtpm 0.10 with OpenSSL 4 the TPM refuses the AK it has just made (`TPM_RC_SIZE` from Load).
fn ak_template() -> Result<Public, tss_esapi::Error> {
    let attributes = ObjectAttributesBuilder::new()
        .with_restricted(true)
        .with_user_with_auth(true)
        .with_sign_encrypt(true)
        .with_decrypt(false)
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .build()?;
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_ecc_parameters(
            PublicEccParametersBuilder::new()
                .with_symmetric(SymmetricDefinitionObject::Null)
                .with_ecc_scheme(EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)))
                .with_curve(EccCurve::NistP256)
                .with_key_derivation_function_scheme(KeyDerivationFunctionScheme::Null)
                .build()?,
        )
        .with_ecc_unique_identifier(EccPoint::default())
        .build()
}

/// Runs `f` with a policy session satisfying the EK's policy A (`PolicySecret(TPM_RH_ENDORSEMENT)`).
fn with_ek_policy<R>(
    ctx: &mut Context,
    f: impl FnOnce(&mut Context, AuthSession) -> Result<R, tss_esapi::Error>,
) -> Result<R, tss_esapi::Error> {
    let session = ctx
        .start_auth_session(
            None,
            None,
            None,
            SessionType::Policy,
            SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
        )?
        .ok_or(tss_esapi::Error::WrapperError(
            tss_esapi::WrapperErrorKind::WrongValueFromTpm,
        ))?;
    let r = ctx
        .execute_with_nullauth_session(|c| {
            c.policy_secret(
                PolicySession::try_from(session)?,
                AuthHandle::Endorsement,
                Default::default(),
                Default::default(),
                Default::default(),
                None,
            )
        })
        .and_then(|_| f(ctx, session));
    let handle: ObjectHandle = SessionHandle::from(session).into();
    let _ = ctx.flush_context(handle);
    r
}

impl AttestationKey {
    /// Creates the EK (as [`read_ek`]) and a fresh AK under it.
    pub fn create(target: &TpmTarget) -> Result<(Self, EkInfo), TpmError> {
        let info = super::probe(target)?;
        let mut ctx = target.open()?;
        let (alg, ek_cert) = choose_ek(&mut ctx);
        let (ek, ek_pub) = ek_public(&mut ctx, alg)?;
        let made = ak_template().and_then(|template| {
            let made = with_ek_policy(&mut ctx, |c, session| {
                c.execute_with_session(Some(session), |c| {
                    c.create(ek, template, None, None, None, None)
                })
            })?;
            let h = with_ek_policy(&mut ctx, |c, session| {
                c.execute_with_session(Some(session), |c| {
                    c.load(ek, made.out_private, made.out_public)
                })
            })?;
            ctx.read_public(h).map(|(p, _, _)| (h, p))
        });
        let (ak, ak_public) = match made {
            Ok(v) => v,
            Err(e) => {
                let _ = ctx.flush_context(ek.into());
                return Err(TpmError::tss("create_ak", e));
            }
        };
        let ek_info = EkInfo {
            alg,
            ek_pub: ek_pub
                .marshall()
                .map_err(|e| TpmError::tss("marshall", e))?,
            ek_cert,
            manufacturer: info.manufacturer,
        };
        Ok((
            Self {
                ctx,
                ek: Some(ek),
                ak,
                ak_public,
            },
            ek_info,
        ))
    }

    /// The AK's `TPMT_PUBLIC` (row 68's `ak_public`).
    pub fn ak_public_area(&self) -> Result<Vec<u8>, TpmError> {
        self.ak_public
            .marshall()
            .map_err(|e| TpmError::tss("marshall", e))
    }

    /// `TPM2_ActivateCredential` on row 68's answer: the decrypted secret. `credential_blob` and
    /// `encrypted_secret` are the marshalled `TPM2B_ID_OBJECT` / `TPM2B_ENCRYPTED_SECRET` exactly as
    /// `TPM2_MakeCredential` produces them (api row 68, D100 F4); see [`tpm2b_contents`].
    pub fn activate(
        &mut self,
        credential_blob: &[u8],
        encrypted_secret: &[u8],
    ) -> Result<Vec<u8>, TpmError> {
        let blob = tpm2b_contents(credential_blob)
            .and_then(|b| IdObject::try_from(b).ok())
            .ok_or(TpmError::Malformed("credential blob"))?;
        let secret = tpm2b_contents(encrypted_secret)
            .and_then(|b| EncryptedSecret::try_from(b).ok())
            .ok_or(TpmError::Malformed("encrypted secret"))?;
        let ak = self.ak;
        let ek = self.ek.ok_or(TpmError::Malformed("already activated"))?;
        let out: Digest = with_ek_policy(&mut self.ctx, |c, ek_session| {
            c.execute_with_sessions((Some(AuthSession::Password), Some(ek_session), None), |c| {
                c.activate_credential(ak, ek, blob, secret)
            })
        })
        .map_err(|e| TpmError::tss("activate_credential", e))?;
        if let Some(ek) = self.ek.take() {
            let _ = self.ctx.flush_context(ek.into());
        }
        Ok(out.value().to_vec())
    }

    fn certify(
        &mut self,
        object: KeyHandle,
        object_session: AuthSession,
        public: &Public,
        challenge: &[u8; 32],
    ) -> Result<TpmCertifyOut, TpmError> {
        let ak = self.ak;
        let data = Data::try_from(challenge.to_vec()).map_err(|e| TpmError::tss("data", e))?;
        let (attest, sig) = self
            .ctx
            .execute_with_sessions(
                (Some(object_session), Some(AuthSession::Password), None),
                |c| c.certify(object.into(), ak, data, SignatureScheme::Null),
            )
            .map_err(|e| super::approval::pin_error(&mut self.ctx, "certify", e))?;
        Ok(TpmCertified {
            public_area: public
                .marshall()
                .map_err(|e| TpmError::tss("marshall", e))?,
            certify_info: attest
                .marshall()
                .map_err(|e| TpmError::tss("marshall", e))?,
            signature: sig.marshall().map_err(|e| TpmError::tss("marshall", e))?,
        })
    }

    /// Loads a blob of `kind` under a fresh SRK in this connection (pinned name checked).
    fn load_blob(&mut self, kind: BlobKind, blob: &[u8]) -> Result<(KeyHandle, Public), TpmError> {
        let b = decode_blob(kind, blob)?;
        let public = b.public.clone();
        let srk = create_srk(&mut self.ctx)?;
        let loaded = check_srk(&mut self.ctx, srk, b.srk_name.as_deref()).and_then(|()| {
            self.ctx
                .execute_with_session(Some(AuthSession::Password), |c| {
                    c.load(srk, b.private, b.public)
                })
                .map_err(load_error)
        });
        let _ = self.ctx.flush_context(srk.into());
        Ok((loaded?, public))
    }

    /// `TPM2_Certify` of the `DeviceSignKP` (empty auth), given its key blob
    /// ([`TpmSigner::key_blob`]).
    pub fn certify_device_key(
        &mut self,
        signer_blob: &[u8],
        challenge: &[u8; 32],
    ) -> Result<TpmCertifyOut, TpmError> {
        let (key, public) = self.load_blob(BlobKind::Signer, signer_blob)?;
        let out = self.certify(key, AuthSession::Password, &public, challenge);
        let _ = self.ctx.flush_context(key.into());
        out
    }

    /// `TPM2_Certify` of the `ApprovalSignKP`; its admin role is the PIN (a wrong one costs a DA try).
    pub fn certify_approval_key(
        &mut self,
        key: &TpmApprovalKey,
        pin: &UnlockPin,
        challenge: &[u8; 32],
    ) -> Result<TpmCertifyOut, TpmError> {
        let (handle, public) = self.load_blob(BlobKind::Approval, key.key_blob())?;
        let out = pin
            .auth()
            .and_then(|a| {
                self.ctx
                    .tr_set_auth(handle.into(), a)
                    .map_err(|e| TpmError::tss("set_auth", e))
            })
            .and_then(|()| {
                // The PIN's HMAC in a session salted with a fresh SRK (as for signing).
                let srk = create_srk(&mut self.ctx)?;
                let session = salted_session(&mut self.ctx, srk, SessionType::Hmac);
                let _ = self.ctx.flush_context(srk.into());
                let session = session?;
                let r = self.certify(handle, session, &public, challenge);
                let h: ObjectHandle = SessionHandle::from(session).into();
                let _ = self.ctx.flush_context(h);
                r
            });
        let _ = self.ctx.flush_context(handle.into());
        out
    }

    /// Test helper: `TPM2_MakeCredential` on this TPM for the AK, as the server does (TPM 2.0 Part 1
    /// §24), so the activation round can be tested without a server.
    #[doc(hidden)]
    pub fn make_credential_for_test(
        &mut self,
        secret: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
        let name = self
            .ctx
            .tr_get_name(self.ak.into())
            .map_err(|e| TpmError::tss("name", e))?;
        let digest = Digest::try_from(secret.to_vec()).map_err(|e| TpmError::tss("digest", e))?;
        let ek = self.ek.ok_or(TpmError::Malformed("already activated"))?;
        let (blob, enc) = self
            .ctx
            .execute_without_session(|c| c.make_credential(ek, digest, name))
            .map_err(|e| TpmError::tss("make_credential", e))?;
        Ok((tpm2b(blob.value()), tpm2b(enc.value())))
    }
}

/// The contents of a marshalled `TPM2B_*` (TPM 2.0 Part 2 §10.4: a big-endian `UINT16` size, then
/// exactly that many bytes), or `None` when the size prefix isn't the remaining length (D100 F4: a
/// buffer framed twice, or cut short, is refused before it reaches the TPM).
pub fn tpm2b_contents(buf: &[u8]) -> Option<&[u8]> {
    let (size, rest) = buf.split_first_chunk::<2>()?;
    (usize::from(u16::from_be_bytes(*size)) == rest.len()).then_some(rest)
}

/// `contents` marshalled as a `TPM2B_*` (test helper; the contents fit in a `UINT16`).
fn tpm2b(contents: &[u8]) -> Vec<u8> {
    let len = u16::try_from(contents.len()).unwrap_or(u16::MAX);
    let mut out = len.to_be_bytes().to_vec();
    out.extend_from_slice(contents);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// A real marshalled `TPM2B_ID_OBJECT`: the server's `MakeCredential` vector `wrap-rsa-seed32`
    /// (`crates/pvault-server/tests/vectors/tpm_credential.json`, from the independent Python
    /// generator): size 0x0044, then `TPM2B_DIGEST(integrityHMAC) ‖ encIdentity`.
    const WRAP_RSA_SEED32_BLOB: &str = "004400204d43d0bc6fc54056454d358a805c620e49500a821fe8b78d3470938abd8c99eed18cc1f980e7af29c1ef787b54eab24be873dd79fd486a812701d53731be1381962f";

    #[test]
    fn row_68_blobs_are_unmarshalled_once() {
        let blob = hex(WRAP_RSA_SEED32_BLOB);
        let inner = tpm2b_contents(&blob).expect("one TPM2B");
        assert_eq!(inner.len(), 0x44);
        // The contents start with the integrity HMAC's own TPM2B_DIGEST (32 bytes).
        assert_eq!(&inner[..2], &[0x00, 0x20]);
        let id = IdObject::try_from(inner).unwrap();
        assert_eq!(
            id.value(),
            inner,
            "the TPM gets the contents, not the size prefix"
        );
        // Framed twice (what the client passed before D100 F4): the outer size isn't the rest.
        let twice = tpm2b(&blob);
        assert_eq!(tpm2b_contents(&twice), Some(blob.as_slice()));
        assert!(
            tpm2b_contents(&blob[2..]).is_none(),
            "bare contents refused"
        );
        assert!(
            tpm2b_contents(&blob[..blob.len() - 1]).is_none(),
            "cut short"
        );
        let mut long = blob.clone();
        long.push(0);
        assert!(tpm2b_contents(&long).is_none(), "trailing byte");
        assert!(tpm2b_contents(&[0x00]).is_none());
        assert_eq!(tpm2b_contents(&[0x00, 0x00]), Some(&[][..]));
    }
}
