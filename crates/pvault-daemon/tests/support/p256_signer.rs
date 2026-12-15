//! A P-256 device key that stands in for the TPM signer in the backend tests: the server allows
//! quick unlock on Linux only for a P-256 key (`quick_unlock_for`, crypto §8.3), and the daemon no
//! longer offers it with a software key (owner report 2026-11-24). Unlike a TPM it keeps the scalar
//! in a data file ([`KEY_FILE`], synthetic tests only), so a restarted daemon on the same
//! directory opens the same key. Never for real use.

#![allow(dead_code)] // each test uses a different part

use std::sync::{Arc, Mutex};

use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
use pvault_core::client::{DeviceSigner, DeviceState};
use pvault_core::device::SignAlg;
use pvault_core::encoding::{AccountId, DeviceId};
use pvault_core::kdf::Kek;
use pvault_core::rng::{OsRng, SecureRng};
use pvault_daemon::backend::{SignerError, SignerFactory, Store};

/// The test key's file in the data dir.
pub const KEY_FILE: &str = "test-p256.key";

/// One P-256 key.
pub struct P256Key(pub SigningKey);

impl DeviceSigner for P256Key {
    fn sign_alg(&self) -> SignAlg {
        SignAlg::P256
    }
    fn public_key(&self) -> Vec<u8> {
        self.0
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }
    fn sign(&self, message: &[u8]) -> pvault_core::client::Result<[u8; 64]> {
        let sig: Signature = self.0.sign(message);
        Ok(sig.normalize_s().to_bytes().into())
    }
    fn wrapped_for_storage(
        &self,
        _kek: &Kek,
        _account_id: &AccountId,
        _device_id: &DeviceId,
    ) -> pvault_core::client::Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

/// Makes and opens [`P256Key`]s, kept in the data dir of `store` once the server accepted them
/// (as the TPM signer keeps its blob).
pub struct StoredP256Signers {
    store: Store,
    pending: Mutex<Option<[u8; 32]>>,
}

impl StoredP256Signers {
    /// For the daemon on `store`.
    pub fn new(store: &Store) -> Arc<Self> {
        Arc::new(Self {
            store: store.clone(),
            pending: Mutex::new(None),
        })
    }
}

impl SignerFactory for StoredP256Signers {
    fn generate(&self, _: &DeviceId) -> Result<Arc<dyn DeviceSigner>, SignerError> {
        let scalar = loop {
            let b = OsRng.array::<32>().unwrap();
            if SigningKey::from_slice(&b).is_ok() {
                break b;
            }
        };
        *self.pending.lock().unwrap() = Some(scalar);
        Ok(Arc::new(P256Key(SigningKey::from_slice(&scalar).unwrap())))
    }
    fn open(&self, state: &DeviceState, _: &Kek) -> Result<Arc<dyn DeviceSigner>, SignerError> {
        let b = self
            .store
            .load_data_file(KEY_FILE)
            .map_err(|e| SignerError::Platform(e.to_string()))?
            .ok_or(SignerError::Missing)?;
        let k = P256Key(SigningKey::from_slice(&b).map_err(|_| SignerError::Unusable)?);
        if k.public_key() != state.sign_pk {
            return Err(SignerError::Unusable);
        }
        Ok(Arc::new(k))
    }
    fn enrolled(&self, _: &DeviceId) -> Result<(), SignerError> {
        match self.pending.lock().unwrap().take() {
            Some(b) => self
                .store
                .save_data_file(KEY_FILE, &b)
                .map_err(|e| SignerError::Platform(e.to_string())),
            None => Ok(()),
        }
    }
}

/// The file the staged upgrade key is kept in (stands in for `device-key.upgrade`).
pub const UPGRADE_FILE: &str = "test-p256.upgrade";

/// D74 tests: a computer whose user gets TPM access later. Until `hardware` is set, new keys are
/// software (Ed25519) keys; afterwards [`SignerFactory::generate`] makes a P-256 key that can be
/// staged and committed like the TPM signer's blob.
pub struct UpgradeSigners {
    inner: StoredP256Signers,
    /// "The TPM is usable now."
    pub hardware: std::sync::atomic::AtomicBool,
}

impl UpgradeSigners {
    /// For the daemon on `store`; `hardware` = whether new keys are P-256 from the start.
    pub fn new(store: &Store, hardware: bool) -> Arc<Self> {
        Arc::new(Self {
            inner: StoredP256Signers {
                store: store.clone(),
                pending: Mutex::new(None),
            },
            hardware: std::sync::atomic::AtomicBool::new(hardware),
        })
    }

    fn load(&self, name: &str) -> Result<Option<P256Key>, SignerError> {
        let b = self
            .inner
            .store
            .load_data_file(name)
            .map_err(|e| SignerError::Platform(e.to_string()))?;
        b.map(|b| {
            SigningKey::from_slice(&b)
                .map(P256Key)
                .map_err(|_| SignerError::Unusable)
        })
        .transpose()
    }
}

impl SignerFactory for UpgradeSigners {
    fn generate(&self, id: &DeviceId) -> Result<Arc<dyn DeviceSigner>, SignerError> {
        if self.hardware.load(std::sync::atomic::Ordering::SeqCst) {
            self.inner.generate(id)
        } else {
            pvault_daemon::backend::SoftwareSigners.generate(id)
        }
    }
    fn open(&self, state: &DeviceState, kek: &Kek) -> Result<Arc<dyn DeviceSigner>, SignerError> {
        if state.sign_alg == SignAlg::P256.code() {
            self.inner.open(state, kek)
        } else {
            pvault_daemon::backend::SoftwareSigners.open(state, kek)
        }
    }
    fn enrolled(&self, id: &DeviceId) -> Result<(), SignerError> {
        self.inner.enrolled(id)
    }
    fn supports_upgrade(&self) -> bool {
        self.hardware.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn stage_upgrade(&self, _: &DeviceId) -> Result<(), SignerError> {
        let b = self
            .inner
            .pending
            .lock()
            .unwrap()
            .ok_or(SignerError::Missing)?;
        self.inner
            .store
            .save_data_file(UPGRADE_FILE, &b)
            .map_err(|e| SignerError::Platform(e.to_string()))
    }
    fn staged_upgrade(&self) -> Result<Option<Arc<dyn DeviceSigner>>, SignerError> {
        Ok(self
            .load(UPGRADE_FILE)?
            .map(|k| Arc::new(k) as Arc<dyn DeviceSigner>))
    }
    fn commit_upgrade(&self) -> Result<(), SignerError> {
        let st = &self.inner.store;
        let b = st
            .load_data_file(UPGRADE_FILE)
            .map_err(|e| SignerError::Platform(e.to_string()))?
            .ok_or(SignerError::Missing)?;
        st.save_data_file(KEY_FILE, &b)
            .map_err(|e| SignerError::Platform(e.to_string()))?;
        st.remove_data_file(UPGRADE_FILE)
            .map_err(|e| SignerError::Platform(e.to_string()))?;
        *self.inner.pending.lock().unwrap() = None;
        Ok(())
    }
    fn discard_upgrade(&self) {
        let _ = self.inner.store.remove_data_file(UPGRADE_FILE);
        *self.inner.pending.lock().unwrap() = None;
    }
}
