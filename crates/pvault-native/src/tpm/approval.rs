//! `ApprovalSignKP` in the TPM (crypto §26.5, "Linux, TPM 2.0").
//!
//! A TPM-resident ECDSA P-256 signing key under the SRK whose `authValue` is the quick-unlock PIN.
//! Every use needs the PIN, and the **TPM** checks it: the object is not `noDA`, so wrong PINs count
//! towards the TPM's dictionary-attack lockout (D60's numbers). The PIN never crosses the bus in
//! clear: it goes into `TPM2_Create`'s `inSensitive` under a salted session with parameter
//! encryption, and later uses prove it by HMAC in a session salted with the SRK.
//!
//! Attributes (crypto §26.11, what the server checks after `TPM2_Certify`): `fixedTPM`,
//! `fixedParent`, `sensitiveDataOrigin`, `sign`, **`userWithAuth`** (the PIN authorises signing),
//! not `decrypt`, not `restricted`, `adminWithPolicy` clear (so `TPM2_ObjectChangeAuth` and
//! `TPM2_Certify` take the PIN too), `noDA` clear.
//!
//! A PIN change is `TPM2_ObjectChangeAuth`: the same key (same public key, the server's registration
//! stays valid) with a new private blob, authorised by the old PIN.

use p256::ecdsa::Signature;
use pvault_core::client::key_fingerprint_text;
use pvault_core::device::P256PublicKey;
use sha2::{Digest as _, Sha256};
use tss_esapi::Context;
use tss_esapi::attributes::ObjectAttributesBuilder;
use tss_esapi::constants::tss::{TPM2_RH_NULL, TPM2_ST_HASHCHECK};
use tss_esapi::constants::{SessionType, Tss2ResponseCodeKind};
use tss_esapi::handles::{KeyHandle, ObjectHandle, SessionHandle};
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{
    Digest, EccPoint, EccScheme, HashScheme, HashcheckTicket, Public, PublicBuilder,
    PublicEccParametersBuilder, Signature as TpmSignature, SignatureScheme,
};
use tss_esapi::traits::Marshall;
use tss_esapi::tss2_esys::TPMT_TK_HASHCHECK;

use super::{
    BlobKind, TpmError, TpmTarget, UnlockPin, check_srk, create_srk, da_status_of, decode_blob,
    encode_blob, kind, load_error, salted_session, srk_name,
};

/// The approval key's template (module docs).
pub(crate) fn approval_template() -> Result<Public, tss_esapi::Error> {
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_admin_with_policy(false)
        .with_no_da(false)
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

/// Checks a stored public area against [`approval_template`] and returns the SEC1 point.
fn approval_public_key(public: &Public) -> Result<[u8; 65], TpmError> {
    let expected = approval_template().map_err(|e| TpmError::tss("approval_template", e))?;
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
        return Err(TpmError::Malformed("approval public"));
    };
    if object_attributes != ea
        || name_hashing_algorithm != en
        || auth_policy != ep
        || parameters != epar
    {
        return Err(TpmError::Malformed("approval template"));
    }
    ecc_point(unique)
}

/// The uncompressed SEC1 encoding of a TPM ECC point, checked to be on P-256.
pub(crate) fn ecc_point(unique: &EccPoint) -> Result<[u8; 65], TpmError> {
    let mut out = [0u8; 65];
    out[0] = 0x04;
    left_pad(unique.x().value(), &mut out[1..33])?;
    left_pad(unique.y().value(), &mut out[33..65])?;
    P256PublicKey::from_sec1_uncompressed(&out).map_err(|_| TpmError::Malformed("ecc point"))?;
    Ok(out)
}

pub(crate) fn left_pad(src: &[u8], dst: &mut [u8]) -> Result<(), TpmError> {
    let src = &src[src.iter().take_while(|&&b| b == 0).count()..];
    if src.len() > dst.len() {
        return Err(TpmError::Malformed("ecc parameter length"));
    }
    let off = dst.len() - src.len();
    dst.fill(0);
    dst[off..].copy_from_slice(src);
    Ok(())
}

/// `r ‖ s` from a TPM ECDSA signature, normalised to low-S.
pub(crate) fn p1363(raw: TpmSignature) -> Result<[u8; 64], TpmError> {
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
    Ok(out)
}

fn flush_session(ctx: &mut Context, session: AuthSession) {
    let handle: ObjectHandle = SessionHandle::from(session).into();
    let _ = ctx.flush_context(handle);
}

/// Maps a failure of a PIN-authorised command: `AuthFail` is a wrong PIN (the DA counter went up),
/// `Lockout` the TPM's lockout.
pub(crate) fn pin_error(ctx: &mut Context, op: &'static str, e: tss_esapi::Error) -> TpmError {
    match kind(e) {
        Some(Tss2ResponseCodeKind::AuthFail) => TpmError::WrongPin {
            tries_left: da_status_of(ctx).ok().map(|d| d.tries_left()),
        },
        Some(Tss2ResponseCodeKind::Lockout) => TpmError::LockedOut {
            interval_s: da_status_of(ctx).ok().map(|d| d.interval_s),
        },
        _ => TpmError::tss(op, e),
    }
}

/// A TPM-resident `ApprovalSignKP` (crypto §26.5). Persist [`key_blob`](Self::key_blob) next to the
/// device key blob (not secret; it works on this TPM only, and only with the PIN). Every method that
/// uses the key takes the PIN; all of them are blocking TPM calls.
#[derive(Clone, PartialEq, Eq)]
pub struct TpmApprovalKey {
    target: TpmTarget,
    blob: Vec<u8>,
    public: [u8; 65],
}

impl core::fmt::Debug for TpmApprovalKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TpmApprovalKey")
            .field("target", &self.target)
            .field("public", &key_fingerprint_text(&self.public))
            .finish_non_exhaustive()
    }
}

impl TpmApprovalKey {
    /// Makes a new approval key with `pin` as its auth value. `srk_name`: the device signer's pinned
    /// SRK ([`super::TpmSigner::srk_name`]); a different SRK is [`TpmError::KeyUnusable`] and the PIN
    /// is never sent.
    pub fn create(
        target: &TpmTarget,
        pin: &UnlockPin,
        srk_name_pin: Option<&[u8]>,
    ) -> Result<Self, TpmError> {
        let mut ctx = target.open()?;
        let srk = create_srk(&mut ctx)?;
        let out = check_srk(&mut ctx, srk, srk_name_pin).and_then(|()| {
            let template =
                approval_template().map_err(|e| TpmError::tss("approval_template", e))?;
            let auth = pin.auth()?;
            let session = salted_session(&mut ctx, srk, SessionType::Hmac)?;
            let created = ctx.execute_with_session(Some(session), |c| {
                c.create(srk, template, Some(auth), None, None, None)
            });
            flush_session(&mut ctx, session);
            let created = created.map_err(|e| TpmError::tss("create", e))?;
            let name = srk_name(&mut ctx, srk)?;
            encode_blob(
                BlobKind::Approval,
                &created.out_public,
                &created.out_private,
                &name,
            )
        });
        let _ = ctx.flush_context(srk.into());
        Self::load(target, &out?)
    }

    /// Parses a stored blob (no TPM access: the key is loaded per use).
    pub fn load(target: &TpmTarget, blob: &[u8]) -> Result<Self, TpmError> {
        let public = approval_public_key(&decode_blob(BlobKind::Approval, blob)?.public)?;
        Ok(Self {
            target: target.clone(),
            blob: blob.to_vec(),
            public,
        })
    }

    /// Whether the key still loads on this TPM (no PIN needed, nothing counted): `false` after a
    /// TPM clear or on another TPM, when a new key must replace it.
    pub fn loads(&self) -> Result<(), TpmError> {
        let b = decode_blob(BlobKind::Approval, &self.blob)?;
        let mut ctx = self.target.open()?;
        let srk = create_srk(&mut ctx)?;
        let loaded = check_srk(&mut ctx, srk, b.srk_name.as_deref()).and_then(|()| {
            ctx.execute_with_session(Some(AuthSession::Password), |c| {
                c.load(srk, b.private, b.public)
            })
            .map_err(load_error)
        });
        if let Ok(k) = &loaded {
            let _ = ctx.flush_context((*k).into());
        }
        let _ = ctx.flush_context(srk.into());
        loaded.map(|_| ())
    }

    /// The bytes to persist.
    pub fn key_blob(&self) -> &[u8] {
        &self.blob
    }

    /// The 65 B uncompressed SEC1 public key (`approval_pk`).
    pub fn public_key_bytes(&self) -> [u8; 65] {
        self.public
    }

    /// The key's `TPMT_PUBLIC`, marshalled (for `TPM2_Certify` evidence).
    pub fn public_area(&self) -> Result<Vec<u8>, TpmError> {
        decode_blob(BlobKind::Approval, &self.blob)?
            .public
            .marshall()
            .map_err(|e| TpmError::tss("marshall", e))
    }

    /// Loads the key under a fresh SRK (checked against the pinned name), runs `f` with the PIN set
    /// as the key's auth, and flushes everything.
    pub(crate) fn with_loaded<R>(
        &self,
        pin: &UnlockPin,
        f: impl FnOnce(&mut Context, KeyHandle, KeyHandle) -> Result<R, TpmError>,
    ) -> Result<R, TpmError> {
        let b = decode_blob(BlobKind::Approval, &self.blob)?;
        let mut ctx = self.target.open()?;
        let srk = create_srk(&mut ctx)?;
        let loaded = check_srk(&mut ctx, srk, b.srk_name.as_deref()).and_then(|()| {
            ctx.execute_with_session(Some(AuthSession::Password), |c| {
                c.load(srk, b.private, b.public)
            })
            .map_err(load_error)
        });
        let out = match loaded {
            Ok(key) => {
                let out = pin
                    .auth()
                    .and_then(|a| {
                        ctx.tr_set_auth(key.into(), a)
                            .map_err(|e| TpmError::tss("set_auth", e))
                    })
                    .and_then(|()| f(&mut ctx, srk, key));
                let _ = ctx.flush_context(key.into());
                out
            }
            Err(e) => Err(e),
        };
        let _ = ctx.flush_context(srk.into());
        out
    }

    /// Signs `message` (ECDSA P-256 over SHA-256 of it) with the PIN: 64 B `r ‖ s`, low-S, checked
    /// against the public key before it is returned. Errors: [`TpmError::WrongPin`] (one DA try
    /// spent), [`TpmError::LockedOut`], [`TpmError::KeyUnusable`] (TPM cleared).
    pub fn sign(&self, message: &[u8], pin: &UnlockPin) -> Result<[u8; 64], TpmError> {
        let digest: [u8; 32] = Sha256::digest(message).into();
        let raw = self.with_loaded(pin, |ctx, srk, key| {
            let digest =
                Digest::try_from(digest.to_vec()).map_err(|e| TpmError::tss("digest", e))?;
            let ticket = HashcheckTicket::try_from(TPMT_TK_HASHCHECK {
                tag: TPM2_ST_HASHCHECK,
                hierarchy: TPM2_RH_NULL,
                digest: Default::default(),
            })
            .map_err(|e| TpmError::tss("ticket", e))?;
            // The PIN proves itself by HMAC in a session salted with the SRK.
            let session = salted_session(ctx, srk, SessionType::Hmac)?;
            let r = ctx.execute_with_session(Some(session), |c| {
                c.sign(
                    key,
                    digest,
                    SignatureScheme::EcDsa {
                        hash_scheme: HashScheme::new(HashingAlgorithm::Sha256),
                    },
                    ticket,
                )
            });
            flush_session(ctx, session);
            r.map_err(|e| pin_error(ctx, "sign", e))
        })?;
        let out = p1363(raw)?;
        P256PublicKey::from_sec1_uncompressed(&self.public)
            .and_then(|pk| pk.verify(message, &out))
            .map_err(|_| TpmError::Malformed("TPM signature does not verify"))?;
        Ok(out)
    }

    /// Changes the PIN (`TPM2_ObjectChangeAuth`, authorised by `old`). The public key stays; store
    /// the returned key's blob in place of this one.
    pub fn change_pin(&self, old: &UnlockPin, new: &UnlockPin) -> Result<Self, TpmError> {
        let b = decode_blob(BlobKind::Approval, &self.blob)?;
        let name = b.srk_name.clone().unwrap_or_default();
        let new_auth = new.auth()?;
        let private = self.with_loaded(old, |ctx, srk, key| {
            let session = salted_session(ctx, srk, SessionType::Hmac)?;
            let r = ctx.execute_with_session(Some(session), |c| {
                c.object_change_auth(key.into(), srk.into(), new_auth)
            });
            flush_session(ctx, session);
            r.map_err(|e| pin_error(ctx, "object_change_auth", e))
        })?;
        let blob = encode_blob(BlobKind::Approval, &b.public, &private, &name)?;
        Self::load(&self.target, &blob)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_is_checked() {
        approval_public_key(&approval_template().unwrap()).unwrap_err();
        let srk = super::super::srk_template().unwrap();
        assert!(matches!(
            approval_public_key(&srk),
            Err(TpmError::Malformed("approval template"))
        ));
    }
}
