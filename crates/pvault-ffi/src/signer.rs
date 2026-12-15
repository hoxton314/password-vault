//! The platform keys, implemented by the app (UniFFI foreign traits):
//!
//! - [`DeviceKey`]: the device's `DeviceSignKP` (crypto §8.1): a Secure Enclave key on iOS, an
//!   Android Keystore key on Android, P-256. The app evaluates biometrics *before* it calls a flow
//!   that signs (iOS: one `LAContext` per unlock; Android: a time-bound key), so [`DeviceKey::sign`]
//!   runs synchronously on a worker thread of this crate.
//! - [`LocalKeyWrapper`]: the platform half of quick unlock (crypto §8.3): wraps / unwraps the 32 B
//!   `LocalWrapKey` (iOS: Secure Enclave ECIES; Android: Keystore AES-GCM with `aad` as the AAD).
//!
//! The public key may come as 65 B uncompressed SEC1 (iOS `SecKeyCopyExternalRepresentation`) or
//! as X.509 `SubjectPublicKeyInfo` DER (Android `PublicKey.getEncoded()`); signatures as DER (both
//! platforms' native form) or 64 B P1363. This module turns them into what the protocol needs
//! (65 B SEC1, 64 B P1363 **low-S**) and verifies each signature against the key before it is sent,
//! so a wrong key alias fails here, with a clear code, not as a server `signature_invalid`.

use std::sync::Arc;

use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey as _;
use pvault_core::client::{DeviceSigner, Error as ClientError};
use pvault_core::device::SignAlg;

use crate::error::{PvaultError, Result, SIGNER_CODE_PREFIX};

/// Why a platform key operation failed. Messages never carry key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum KeyError {
    /// The user dismissed the biometric / passcode prompt.
    #[error("cancelled by the user")]
    Cancelled,
    /// The key no longer exists or can't be used (biometric enrolment changed, key deleted). The
    /// app must stop using it: device key → enrol again; local-unlock key → master password.
    #[error("the key was invalidated")]
    Invalidated,
    /// The key exists but its user-authentication window is closed (Android: a time-bound key's
    /// `UserNotAuthenticatedException`; iOS: the unlock's `LAContext` can no longer be used). Not
    /// a reason to delete anything: authenticate again and retry.
    #[error("the user is not authenticated for this key")]
    NotAuthenticated,
    /// Anything else (`message` for logs, no secrets).
    #[error("{detail}")]
    Failed {
        /// Log text (no secrets).
        detail: String,
    },
}

impl KeyError {
    fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "key_cancelled",
            Self::Invalidated => "key_invalidated",
            Self::NotAuthenticated => "key_not_authenticated",
            Self::Failed { .. } => "key_failed",
        }
    }
}

impl From<KeyError> for PvaultError {
    fn from(e: KeyError) -> Self {
        PvaultError::key(e.code(), e.to_string())
    }
}

/// The device's P-256 `DeviceSignKP` in the Secure Enclave / Android Keystore (crypto §8.1),
/// implemented by the app.
#[uniffi::export(with_foreign)]
pub trait DeviceKey: Send + Sync {
    /// The public key: 65 B uncompressed SEC1 point, or X.509 `SubjectPublicKeyInfo` DER.
    fn public_key(&self) -> Vec<u8>;
    /// Signs `message` with ECDSA P-256 over SHA-256 of the message (iOS
    /// `.ecdsaSignatureMessageX962SHA256`, Android `SHA256withECDSA`). Returns the platform's DER
    /// signature (or 64 B `r ‖ s`); the library normalises it. Called on a background thread; the
    /// user authentication must already be satisfied.
    fn sign(&self, message: Vec<u8>) -> core::result::Result<Vec<u8>, KeyError>;
}

/// The platform wrap of the quick-unlock `LocalWrapKey` (crypto §8.3), implemented by the app.
#[uniffi::export(with_foreign)]
pub trait LocalKeyWrapper: Send + Sync {
    /// Wraps the 32 B `key` (iOS: `SecKeyCreateEncryptedData` with the Secure Enclave key's public
    /// half; Android: Keystore AES-256-GCM, `aad` as the AAD, IV prepended). Returns the wrap. The
    /// app must not keep `key` (overwrite its copy).
    fn wrap(&self, key: Vec<u8>, aad: Vec<u8>) -> core::result::Result<Vec<u8>, KeyError>;
    /// Unwraps what [`wrap`](Self::wrap) returned, with the same `aad`, back to the 32 B key.
    fn unwrap(&self, wrapped: Vec<u8>, aad: Vec<u8>) -> core::result::Result<Vec<u8>, KeyError>;
}

/// A P-256 public key in the protocol's form (65 B uncompressed SEC1) from SEC1 or SPKI DER.
pub(crate) fn normalise_public_key(bytes: &[u8]) -> Result<VerifyingKey> {
    let key = if bytes.first() == Some(&0x30) {
        VerifyingKey::from_public_key_der(bytes)
            .map_err(|_| PvaultError::key("bad_public_key", "not a P-256 SubjectPublicKeyInfo"))?
    } else {
        VerifyingKey::from_sec1_bytes(bytes)
            .map_err(|_| PvaultError::key("bad_public_key", "not a P-256 SEC1 point"))?
    };
    Ok(key)
}

fn sec1(key: &VerifyingKey) -> Vec<u8> {
    key.to_sec1_point(false).as_bytes().to_vec()
}

/// A DER or P1363 ECDSA signature as 64 B P1363, low-S (crypto §8.1).
pub(crate) fn normalise_signature(sig: &[u8]) -> Result<Signature> {
    let s = if sig.len() == 64 {
        Signature::from_slice(sig)
    } else {
        Signature::from_der(sig)
    }
    .map_err(|_| PvaultError::key("bad_signature", "not an ECDSA P-256 signature"))?;
    Ok(s.normalize_s())
}

/// Adapts the app's [`DeviceKey`] to core's [`DeviceSigner`].
#[derive(Clone)]
pub(crate) struct ForeignSigner {
    key: Arc<dyn DeviceKey>,
    verifying: VerifyingKey,
    public: Vec<u8>,
}

impl ForeignSigner {
    pub(crate) fn new(key: Arc<dyn DeviceKey>) -> Result<Self> {
        let verifying = normalise_public_key(&key.public_key())?;
        Ok(Self {
            public: sec1(&verifying),
            verifying,
            key,
        })
    }

    fn sign_checked(&self, message: &[u8]) -> Result<[u8; 64]> {
        let raw = self.key.sign(message.to_vec())?;
        let sig = normalise_signature(&raw)?;
        self.verifying.verify(message, &sig).map_err(|_| {
            PvaultError::key(
                "bad_signature",
                "the device key's signature does not verify with its public key",
            )
        })?;
        let mut out = [0u8; 64];
        out.copy_from_slice(&sig.to_bytes());
        Ok(out)
    }
}

impl DeviceSigner for ForeignSigner {
    fn sign_alg(&self) -> SignAlg {
        SignAlg::P256
    }

    fn public_key(&self) -> Vec<u8> {
        self.public.clone()
    }

    fn sign(&self, message: &[u8]) -> pvault_core::client::Result<[u8; 64]> {
        self.sign_checked(message)
            .map_err(|e| ClientError::Signer(format!("{SIGNER_CODE_PREFIX}{} {e}", e.code())))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer as _;
    use p256::pkcs8::EncodePublicKey as _;
    use pvault_core::rng::{OsRng, SecureRng as _};

    /// A software P-256 key behind the foreign trait (the tests' Secure Enclave).
    pub(crate) struct SoftKey {
        pub sk: SigningKey,
        pub spki: bool,
        pub high_s: bool,
    }

    impl SoftKey {
        pub(crate) fn new() -> Self {
            Self {
                sk: SigningKey::from_slice(&OsRng.array::<32>().unwrap()).unwrap(),
                spki: false,
                high_s: false,
            }
        }
    }

    impl DeviceKey for SoftKey {
        fn public_key(&self) -> Vec<u8> {
            if self.spki {
                self.sk
                    .verifying_key()
                    .to_public_key_der()
                    .unwrap()
                    .as_bytes()
                    .to_vec()
            } else {
                sec1(self.sk.verifying_key())
            }
        }
        fn sign(&self, message: Vec<u8>) -> core::result::Result<Vec<u8>, KeyError> {
            let s: Signature = self.sk.sign(&message);
            let s = s.normalize_s();
            if self.high_s {
                // r ‖ (n − s): the same signature, high-S, as some platforms return it.
                let (r, s) = s.split_scalars();
                let hs = Signature::from_scalars(r, -*s).unwrap();
                return Ok(hs.to_bytes().to_vec());
            }
            Ok(s.to_der().as_bytes().to_vec())
        }
    }

    #[test]
    fn keys_and_signatures_are_normalised_and_checked() {
        for (spki, high_s) in [(false, false), (true, false), (false, true)] {
            let k = SoftKey {
                spki,
                high_s,
                ..SoftKey::new()
            };
            let expect = sec1(k.sk.verifying_key());
            let s = ForeignSigner::new(Arc::new(k)).unwrap();
            assert_eq!(s.public_key(), expect);
            assert_eq!(s.public_key().len(), 65);
            let sig = s.sign(b"message").unwrap();
            let p = pvault_core::device::P256PublicKey::from_sec1_uncompressed(&expect).unwrap();
            p.verify(b"message", &sig).unwrap();
        }
        // A key that signs with another private key is refused before anything is sent.
        struct Wrong(SoftKey, SoftKey);
        impl DeviceKey for Wrong {
            fn public_key(&self) -> Vec<u8> {
                self.0.public_key()
            }
            fn sign(&self, m: Vec<u8>) -> core::result::Result<Vec<u8>, KeyError> {
                self.1.sign(m)
            }
        }
        let s = ForeignSigner::new(Arc::new(Wrong(SoftKey::new(), SoftKey::new()))).unwrap();
        let e = PvaultError::from(s.sign(b"m").unwrap_err());
        assert_eq!(e.code(), "bad_signature");
        // Platform errors keep their code through the core.
        struct Cancel(SoftKey);
        impl DeviceKey for Cancel {
            fn public_key(&self) -> Vec<u8> {
                self.0.public_key()
            }
            fn sign(&self, _: Vec<u8>) -> core::result::Result<Vec<u8>, KeyError> {
                Err(KeyError::Cancelled)
            }
        }
        let s = ForeignSigner::new(Arc::new(Cancel(SoftKey::new()))).unwrap();
        assert_eq!(
            PvaultError::from(s.sign(b"m").unwrap_err()).code(),
            "key_cancelled"
        );
        assert!(normalise_public_key(&[4; 65]).is_err());
    }
}
