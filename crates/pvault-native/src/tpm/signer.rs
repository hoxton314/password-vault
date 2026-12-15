//! `DeviceSignKP` in the TPM (crypto §8.1, "Linux with TPM 2.0").

use std::sync::{Mutex, PoisonError};

use p256::ecdsa::Signature;
use pvault_core::client::{self, DeviceSigner, key_fingerprint_text};
use pvault_core::device::{P256PublicKey, SignAlg};
use sha2::{Digest as _, Sha256};
use tss_esapi::Context;
use tss_esapi::attributes::ObjectAttributesBuilder;
use tss_esapi::constants::tss::{TPM2_RH_NULL, TPM2_ST_HASHCHECK};
use tss_esapi::handles::KeyHandle;
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{
    Digest, EccPoint, EccScheme, HashScheme, HashcheckTicket, Public, PublicBuilder,
    PublicEccParametersBuilder, Signature as TpmSignature, SignatureScheme,
};
use tss_esapi::tss2_esys::TPMT_TK_HASHCHECK;

use super::{
    BlobKind, TpmError, TpmTarget, check_srk, create_srk, decode_blob, encode_blob, load_error,
    srk_name,
};

/// The signing key's template: ECDSA P-256 / SHA-256, unrestricted, made inside the TPM
/// (`sensitiveDataOrigin`), bound to this TPM and this parent (`fixedTPM`, `fixedParent`), empty
/// auth, `noDA` (it has no secret to guess, so it must never push the DA counter).
fn signer_template() -> Result<Public, tss_esapi::Error> {
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_no_da(true)
        .with_sign_encrypt(true)
        .build()?;
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_ecc_parameters(
            PublicEccParametersBuilder::new_unrestricted_signing_key(
                EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)),
                EccCurve::NistP256,
            )
            .build()?,
        )
        .with_ecc_unique_identifier(EccPoint::default())
        .build()
}

/// Checks that a stored public area is our signing template (any `unique`) and returns the 65 B
/// uncompressed SEC1 public key.
fn public_key_of(public: &Public) -> Result<[u8; 65], TpmError> {
    let expected = signer_template().map_err(|e| TpmError::tss("signer_template", e))?;
    let (
        Public::Ecc {
            object_attributes,
            name_hashing_algorithm,
            auth_policy,
            parameters,
            unique,
        },
        Public::Ecc {
            object_attributes: ea,
            name_hashing_algorithm: en,
            auth_policy: ep,
            parameters: epar,
            ..
        },
    ) = (public, &expected)
    else {
        return Err(TpmError::Malformed("signer public"));
    };
    if object_attributes != ea
        || name_hashing_algorithm != en
        || auth_policy != ep
        || parameters != epar
    {
        return Err(TpmError::Malformed("signer template"));
    }
    let mut out = [0u8; 65];
    out[0] = 0x04;
    left_pad(unique.x().value(), &mut out[1..33])?;
    left_pad(unique.y().value(), &mut out[33..65])?;
    // Must be a valid point in core's one registered encoding.
    P256PublicKey::from_sec1_uncompressed(&out).map_err(|_| TpmError::Malformed("signer point"))?;
    Ok(out)
}

/// Copies a big-endian integer into `dst`, left-padded with zeros (TPMs may drop leading zeros).
fn left_pad(src: &[u8], dst: &mut [u8]) -> Result<(), TpmError> {
    let src = &src[src.iter().take_while(|&&b| b == 0).count()..];
    if src.len() > dst.len() {
        return Err(TpmError::Malformed("ecc parameter length"));
    }
    let off = dst.len() - src.len();
    dst.fill(0);
    dst[off..].copy_from_slice(src);
    Ok(())
}

/// The key loaded on an open connection. With `/dev/tpmrm0` the kernel swaps it out when other
/// clients need the slots, so it can stay loaded for the daemon's lifetime.
struct Loaded {
    ctx: Context,
    key: KeyHandle,
}

impl Loaded {
    fn open(target: &TpmTarget, blob: &[u8]) -> Result<Self, TpmError> {
        let b = decode_blob(BlobKind::Signer, blob)?;
        let mut ctx = target.open()?;
        let srk = create_srk(&mut ctx)?;
        let loaded = check_srk(&mut ctx, srk, b.srk_name.as_deref()).and_then(|()| {
            ctx.execute_with_session(Some(AuthSession::Password), |c| {
                c.load(srk, b.private, b.public)
            })
            .map_err(load_error)
        });
        // The SRK isn't needed for signing; free its slot either way.
        let _ = ctx.flush_context(srk.into());
        let key = loaded?;
        Ok(Self { ctx, key })
    }

    fn sign(&mut self, digest: &[u8; 32]) -> Result<TpmSignature, TpmError> {
        let digest = Digest::try_from(digest.to_vec()).map_err(|e| TpmError::tss("digest", e))?;
        let ticket = HashcheckTicket::try_from(TPMT_TK_HASHCHECK {
            tag: TPM2_ST_HASHCHECK,
            hierarchy: TPM2_RH_NULL,
            digest: Default::default(),
        })
        .map_err(|e| TpmError::tss("ticket", e))?;
        let key = self.key;
        self.ctx
            .execute_with_session(Some(AuthSession::Password), |c| {
                c.sign(
                    key,
                    digest,
                    SignatureScheme::EcDsa {
                        hash_scheme: HashScheme::new(HashingAlgorithm::Sha256),
                    },
                    ticket,
                )
            })
            .map_err(|e| TpmError::tss("sign", e))
    }
}

/// A TPM-resident ECDSA P-256 `DeviceSignKP` (crypto §8.1). Persist [`key_blob`](Self::key_blob) in
/// `~/.local/share/pvault/` (it is not secret, and it works on this TPM only) and rebuild with
/// [`load`](Self::load). Signing is blocking (a TPM command, a few ms to ~100 ms): call it from a
/// blocking thread in async code.
pub struct TpmSigner {
    target: TpmTarget,
    blob: Vec<u8>,
    public: [u8; 65],
    loaded: Mutex<Option<Loaded>>,
}

impl TpmSigner {
    /// Makes a new key in the TPM (at enrolment). Store [`key_blob`](Self::key_blob) once the server
    /// accepted the enrolment.
    pub fn create(target: &TpmTarget) -> Result<Self, TpmError> {
        let mut ctx = target.open()?;
        let srk = create_srk(&mut ctx)?;
        let template = signer_template().map_err(|e| TpmError::tss("signer_template", e))?;
        let name = srk_name(&mut ctx, srk);
        let created = ctx.execute_with_session(Some(AuthSession::Password), |c| {
            c.create(srk, template, None, None, None, None)
        });
        let _ = ctx.flush_context(srk.into());
        let name = name?;
        let created = created.map_err(|e| TpmError::tss("create", e))?;
        let blob = encode_blob(
            BlobKind::Signer,
            &created.out_public,
            &created.out_private,
            &name,
        )?;
        drop(ctx);
        Self::load(target, &blob)
    }

    /// Loads a stored key blob into the TPM. Fails with [`TpmError::KeyUnusable`] if the blob
    /// belongs to another TPM or this TPM was cleared (then the device enrols again).
    pub fn load(target: &TpmTarget, blob: &[u8]) -> Result<Self, TpmError> {
        let public = public_key_of(&decode_blob(BlobKind::Signer, blob)?.public)?;
        let loaded = Loaded::open(target, blob)?;
        Ok(Self {
            target: target.clone(),
            blob: blob.to_vec(),
            public,
            loaded: Mutex::new(Some(loaded)),
        })
    }

    /// The bytes to persist (`TPMT_PUBLIC` + the SRK-encrypted private area, crypto §8.1).
    pub fn key_blob(&self) -> &[u8] {
        &self.blob
    }

    /// The SRK name pinned in the key blob at enrolment (P3A-12); `None` for a blob made before
    /// the pin existed. Pass it to [`super::seal_quick_unlock_pinned`].
    pub fn srk_name(&self) -> Option<Vec<u8>> {
        decode_blob(BlobKind::Signer, &self.blob)
            .ok()
            .and_then(|b| b.srk_name)
    }

    /// The 65 B uncompressed SEC1 public key, as registered with the server.
    pub fn public_key_bytes(&self) -> [u8; 65] {
        self.public
    }

    /// Signs `message` (ECDSA P-256, SHA-256 of the message) and returns `r ‖ s` normalised to low-S.
    /// Retries once on a fresh connection if the first attempt fails (e.g. the resource manager lost
    /// the object). Checks the signature with core's verifier before returning it.
    pub fn sign_message(&self, message: &[u8]) -> Result<[u8; 64], TpmError> {
        let digest: [u8; 32] = Sha256::digest(message).into();
        let mut guard = self.loaded.lock().unwrap_or_else(PoisonError::into_inner);
        let first = match guard.as_mut() {
            Some(l) => l.sign(&digest),
            None => Err(TpmError::Malformed("not loaded")),
        };
        let raw = match first {
            Ok(sig) => sig,
            Err(e) if e.is_unavailable() => return Err(e),
            Err(_) => {
                *guard = None;
                let mut fresh = Loaded::open(&self.target, &self.blob)?;
                let sig = fresh.sign(&digest)?;
                *guard = Some(fresh);
                sig
            }
        };
        drop(guard);
        let TpmSignature::EcDsa(ecc) = raw else {
            return Err(TpmError::Malformed("signature type"));
        };
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        left_pad(ecc.signature_r().value(), &mut r)?;
        left_pad(ecc.signature_s().value(), &mut s)?;
        let sig = Signature::from_scalars(r, s)
            .map_err(|_| TpmError::Malformed("signature scalars"))?
            .normalize_s();
        let mut out = [0u8; 64];
        out.copy_from_slice(&sig.to_bytes());
        P256PublicKey::from_sec1_uncompressed(&self.public)
            .and_then(|pk| pk.verify(message, &out))
            .map_err(|_| TpmError::Malformed("TPM signature does not verify"))?;
        Ok(out)
    }
}

impl core::fmt::Debug for TpmSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TpmSigner")
            .field("target", &self.target)
            .field("public", &key_fingerprint_text(&self.public))
            .finish_non_exhaustive()
    }
}

impl DeviceSigner for TpmSigner {
    fn sign_alg(&self) -> SignAlg {
        SignAlg::P256
    }

    fn public_key(&self) -> Vec<u8> {
        self.public.to_vec()
    }

    fn sign(&self, message: &[u8]) -> client::Result<[u8; 64]> {
        self.sign_message(message)
            .map_err(|e| client::Error::Signer(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn left_pad_handles_short_and_long() {
        let mut d = [9u8; 4];
        left_pad(&[1, 2], &mut d).unwrap();
        assert_eq!(d, [0, 0, 1, 2]);
        left_pad(&[0, 0, 0, 0, 5], &mut d).unwrap();
        assert_eq!(d, [0, 0, 0, 5]);
        assert!(left_pad(&[1, 2, 3, 4, 5], &mut d).is_err());
    }

    #[test]
    fn template_is_checked() {
        // The SRK template is an ECC key too, but not ours.
        let srk = super::super::srk_template().unwrap();
        assert!(matches!(
            public_key_of(&srk),
            Err(TpmError::Malformed("signer template"))
        ));
    }

    #[test]
    fn signer_is_send_and_sync() {
        fn check<T: Send + Sync>() {}
        check::<TpmSigner>();
    }
}
