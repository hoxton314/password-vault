//! The TPM behind the backend's seams on Windows: a P-256 `DeviceSignKP` in the Platform Crypto
//! Provider (crypto §8.1) and PIN-protected quick unlock (§8.3), both from `pvault_win::ncrypt`.
//! The Windows counterpart of `pvault_daemon::backend::tpm` (Linux), with the same rules:
//!
//! - [`platform_parts`] probes PCP at start; no TPM 2.0 means the software signer (Ed25519 wrapped
//!   by `KEK`, `SoftwareSigners`) and master-password-only unlock (`NoQuickUnlock`).
//! - A device keeps the kind of key it enrolled with: an Ed25519 device stays software even when
//!   a TPM appears later; a P-256 device without a usable TPM can't open its key.
//! - Blocking NCrypt calls (key generation, signing) run under `block_in_place` on the
//!   multi-threaded runtime ([`blocking`]); wrap / unwrap already run on `spawn_blocking` (the
//!   backend's quick-unlock path).
//!
//! What Windows adds: PCP keys live in the user's key store, not in our data dir, so they are
//! deleted explicitly — the quick-unlock key whenever the record is dropped
//! ([`QuickUnlock::discard`]: turned off, 5 wrong PINs, expired, unusable, sign-out) and before
//! each new wrap; the signing keys at sign-out ([`SignerFactory::signed_out`]); and anything left
//! by a crash or a failed enrolment at the next start ([`startup_cleanup`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use pvault_core::client::{DeviceSigner, DeviceState};
use pvault_core::device::{LocalWrapKey, P256PublicKey, SignAlg, StoredLocalUnlock};
use pvault_core::encoding::DeviceId;
use pvault_core::kdf::Kek;
use pvault_core::secret::{SecretArray, SecretString};
use pvault_daemon::backend::{
    BackendParts, NoQuickUnlock, QuickKind, QuickUnlock, QuickUnlockError, SecurityKeys,
    SignerError, SignerFactory, SoftwareSigners, Store, wall_clock_ms,
};
use pvault_win::ncrypt::{
    DeviceKeyRef, HrKind, NcryptError, Pin, QUICK_PREFIX, QuickKey, QuickWrap, SIGN_PREFIX,
    SignKey, is_quick_key_name, is_sign_key_name, list_keys, normalize_low_s, probe,
    quick_key_name, sign_key_name,
};
use sha2::{Digest, Sha256};

/// The data-dir file naming this device's PCP key ([`DeviceKeyRef`]). The same name as Linux's TPM
/// key blob on purpose: the backend's sign-out wipe (`Store::delete_local_extras`) deletes it.
const KEY_REF: &str = "device-key.tpm";

/// Runs a blocking NCrypt call without stalling the async runtime's other tasks.
fn blocking<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

fn signer_error(e: NcryptError) -> SignerError {
    match e.kind() {
        // The reference file is there but the PCP key is gone or no longer loads (TPM cleared,
        // profile key store wiped): the device enrols again.
        HrKind::KeyMissing | HrKind::KeyUnusable => SignerError::Unusable,
        _ => SignerError::Platform(e.to_string()),
    }
}

// --- device signing key -------------------------------------------------------------------------

/// A PCP ECDSA P-256 `DeviceSignKP`.
struct PcpSigner {
    name: String,
    public: [u8; 65],
    key: Mutex<Option<SignKey>>,
}

impl PcpSigner {
    fn new(name: String, key: SignKey) -> Result<Self, NcryptError> {
        let public = key.public_key()?;
        Ok(Self {
            name,
            public,
            key: Mutex::new(Some(key)),
        })
    }

    /// SHA-256 + `NCryptSignHash`, normalised to low-S and verified before it is returned (as the
    /// Linux signer). Retries once on a freshly opened handle unless the key is gone.
    fn sign_message(&self, message: &[u8]) -> Result<[u8; 64], NcryptError> {
        let digest: [u8; 32] = Sha256::digest(message).into();
        let mut guard = self.key.lock().unwrap_or_else(|e| e.into_inner());
        let first = match guard.as_ref() {
            Some(k) => k.sign_digest(&digest),
            None => Err(NcryptError::malformed("key not open")),
        };
        let raw = match first {
            Ok(sig) => sig,
            Err(e) if matches!(e.kind(), HrKind::KeyMissing | HrKind::KeyUnusable) => {
                return Err(e);
            }
            Err(_) => {
                *guard = None;
                let fresh = SignKey::open(&self.name)?;
                let sig = fresh.sign_digest(&digest)?;
                *guard = Some(fresh);
                sig
            }
        };
        drop(guard);
        let sig = normalize_low_s(&raw).ok_or(NcryptError::malformed("signature scalars"))?;
        P256PublicKey::from_sec1_uncompressed(&self.public)
            .and_then(|pk| pk.verify(message, &sig))
            .map_err(|_| NcryptError::malformed("PCP signature does not verify"))?;
        Ok(sig)
    }
}

impl DeviceSigner for PcpSigner {
    fn sign_alg(&self) -> SignAlg {
        SignAlg::P256
    }

    fn public_key(&self) -> Vec<u8> {
        self.public.to_vec()
    }

    fn sign(&self, message: &[u8]) -> pvault_core::client::Result<[u8; 64]> {
        blocking(|| self.sign_message(message))
            .map_err(|e| pvault_core::client::Error::Signer(e.to_string()))
    }
}

/// PCP keys for new devices when a TPM is there; each enrolled device opens with the kind it has.
pub struct WinSigners {
    tpm: bool,
    store: Store,
    /// Key names made for devices the server hasn't accepted yet.
    pending: Mutex<HashMap<DeviceId, String>>,
}

impl WinSigners {
    /// `tpm` = whether the probe found a usable TPM 2.0.
    pub fn new(tpm: bool, store: Store) -> Self {
        Self {
            tpm,
            store,
            pending: Mutex::new(HashMap::new()),
        }
    }
}

impl SignerFactory for WinSigners {
    fn generate(&self, device_id: &DeviceId) -> Result<Arc<dyn DeviceSigner>, SignerError> {
        if !self.tpm {
            return SoftwareSigners.generate(device_id);
        }
        let name = sign_key_name(device_id.as_bytes());
        let signer =
            blocking(|| SignKey::create(&name).and_then(|k| PcpSigner::new(name.clone(), k)))
                .map_err(signer_error)?;
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(*device_id, name);
        Ok(Arc::new(signer))
    }

    fn open(&self, state: &DeviceState, kek: &Kek) -> Result<Arc<dyn DeviceSigner>, SignerError> {
        match SignAlg::from_code(state.sign_alg) {
            Ok(SignAlg::P256) => {
                if !self.tpm {
                    return Err(SignerError::Platform(
                        "this device's key is in the TPM, and no TPM is usable".into(),
                    ));
                }
                let bytes = self
                    .store
                    .load_data_file(KEY_REF)
                    .map_err(|e| SignerError::Platform(e.to_string()))?
                    .ok_or(SignerError::Missing)?;
                let r = DeviceKeyRef::parse(&bytes)
                    .map_err(|e| SignerError::Platform(e.to_string()))?;
                // The key must be this device's (its name comes from the device id).
                if r.key_name != sign_key_name(state.device_id.as_bytes()) {
                    return Err(SignerError::Unusable);
                }
                let signer = blocking(|| {
                    SignKey::open(&r.key_name).and_then(|k| PcpSigner::new(r.key_name.clone(), k))
                })
                .map_err(signer_error)?;
                if signer.public.as_slice() != state.sign_pk.as_slice() {
                    return Err(SignerError::Unusable);
                }
                Ok(Arc::new(signer))
            }
            _ => SoftwareSigners.open(state, kek),
        }
    }

    fn enrolled(&self, device_id: &DeviceId) -> Result<(), SignerError> {
        let name = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(device_id);
        match name {
            Some(key_name) => self
                .store
                .save_data_file(KEY_REF, &DeviceKeyRef { key_name }.encode())
                .map_err(|e| SignerError::Platform(e.to_string())),
            None => Ok(()),
        }
    }

    fn signed_out(&self) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        if self.tpm {
            blocking(|| delete_keys(SIGN_PREFIX, is_sign_key_name, None));
        }
    }
}

// --- quick unlock -------------------------------------------------------------------------------

/// Deletes this user's PCP keys under `prefix` that pass `ours`, except `keep`. Best effort.
fn delete_keys(prefix: &str, ours: fn(&str) -> bool, keep: Option<&str>) {
    let names = match list_keys(prefix) {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(error = %e, "listing PCP keys");
            return;
        }
    };
    for name in names.iter().filter(|n| ours(n) && Some(n.as_str()) != keep) {
        match pvault_win::ncrypt::delete_key(name) {
            Ok(()) => tracing::info!(key = %name, "deleted PCP key"),
            Err(e) => tracing::warn!(key = %name, error = %e, "could not delete a PCP key"),
        }
    }
}

fn unwrap_error(e: NcryptError) -> QuickUnlockError {
    match e.kind() {
        HrKind::WrongPin => QuickUnlockError::WrongPin,
        HrKind::LockedOut => QuickUnlockError::LockedOut,
        HrKind::KeyMissing | HrKind::KeyUnusable => QuickUnlockError::Unusable,
        HrKind::NoTpm | HrKind::Other => QuickUnlockError::Platform(e.to_string()),
    }
}

fn pin(p: &SecretString) -> Result<Pin, QuickUnlockError> {
    Pin::new(p.expose_secret()).map_err(|e| QuickUnlockError::Platform(e.to_string()))
}

/// Quick unlock with a PCP RSA-2048 key whose usage auth is the PIN (see `pvault_win::ncrypt`).
/// One key per enabled record: a new one per wrap (wraps happen only when the user turns quick
/// unlock on), the previous one deleted.
#[derive(Debug, Default, Clone, Copy)]
pub struct WinQuickUnlock;

impl WinQuickUnlock {
    fn wrap_new(key: &[u8; 32], pin: &Pin) -> Result<QuickWrap, NcryptError> {
        let mut rnd = [0u8; 16];
        getrandom::fill(&mut rnd).map_err(|_| NcryptError::malformed("OS randomness"))?;
        let name = quick_key_name(&rnd);
        // RSA keygen in the TPM: seconds. We're on the backend's blocking thread.
        let made = QuickKey::create(&name, pin).and_then(|k| {
            let ciphertext = k.encrypt(key)?;
            drop(k);
            // Self-test with the right PIN (no DA cost): the record must open before it is kept,
            // so a provider that can't do OAEP-SHA-256 fails here, not at the next unlock.
            let back = QuickKey::open(&name, pin)?.decrypt(&ciphertext)?;
            if back.as_slice() != key.as_slice() {
                return Err(NcryptError::malformed("quick-unlock self-test"));
            }
            Ok(ciphertext)
        });
        match made {
            Ok(ciphertext) => {
                // The previous record's key (if any): its record is about to be replaced.
                delete_keys(QUICK_PREFIX, is_quick_key_name, Some(&name));
                Ok(QuickWrap {
                    key_name: name,
                    ciphertext,
                })
            }
            Err(e) => {
                let _ = pvault_win::ncrypt::delete_key(&name);
                Err(e)
            }
        }
    }
}

impl QuickUnlock for WinQuickUnlock {
    fn available(&self) -> bool {
        true
    }

    fn wrap(&self, key: &LocalWrapKey, p: &SecretString) -> Result<Vec<u8>, QuickUnlockError> {
        // SPEC-DEVIATION (D60 says 4; owner to confirm): 6 on Windows, see
        // `events::WINDOWS_MIN_QUICK_PIN`. Only new records are checked; unwrap takes any length.
        if !crate::events::windows_pin_long_enough(p.expose_secret()) {
            return Err(QuickUnlockError::Platform(
                crate::events::WINDOWS_PIN_TOO_SHORT.into(),
            ));
        }
        let pin = pin(p)?;
        Self::wrap_new(key.expose_secret(), &pin)
            .map(|w| w.encode())
            .map_err(|e| match e.kind() {
                HrKind::LockedOut => QuickUnlockError::LockedOut,
                _ => QuickUnlockError::Platform(e.to_string()),
            })
    }

    fn unwrap(&self, wrapped: &[u8], p: &SecretString) -> Result<LocalWrapKey, QuickUnlockError> {
        let w = QuickWrap::parse(wrapped).map_err(|_| QuickUnlockError::Unusable)?;
        let pin = pin(p)?;
        let k = QuickKey::open(&w.key_name, &pin)
            .and_then(|k| k.decrypt(&w.ciphertext))
            .map_err(unwrap_error)?;
        let arr = SecretArray::<32>::from_slice(&k[..])
            .map_err(|_| QuickUnlockError::Platform("unwrapped key length".into()))?;
        Ok(LocalWrapKey::from_secret(arr))
    }

    fn discard(&self) {
        blocking(|| delete_keys(QUICK_PREFIX, is_quick_key_name, None));
    }
}

/// The logon is ending (logoff, restart, shutdown; `events::ends_logon`): deletes the quick-unlock
/// record and its wrong-PIN count, and the PCP key behind it (crypto §8.3: on Linux the record is
/// on a tmpfs that the logout clears). Runs synchronously in the session window's handler, right
/// after the lock: Windows may end the process as soon as the handler returns. A power cut skips
/// this; the boot-id check in [`startup_cleanup`] then deletes the record at the next start.
pub fn forget_quick_unlock(store: &Store, quick: &dyn QuickUnlock) {
    match store.delete_quick() {
        Ok(()) => tracing::info!("end of logon: quick-unlock record deleted"),
        Err(e) => {
            tracing::warn!(error = %e, "end of logon: could not delete the quick-unlock record")
        }
    }
    quick.discard();
}

// --- start --------------------------------------------------------------------------------------

/// Probes PCP and builds the parts: PCP signer + PCP quick unlock if a TPM 2.0 works, else the
/// software signer and no quick unlock. Never fails: the fallback is always usable.
pub fn platform_parts(store: &Store, keys: Arc<dyn SecurityKeys>) -> (BackendParts, bool) {
    match probe() {
        Ok(info) => {
            tracing::info!(platform = %info.platform_type, "TPM found: TPM device key and quick unlock");
            let parts = BackendParts {
                signers: Arc::new(WinSigners::new(true, store.clone())),
                quick: Arc::new(WinQuickUnlock),
                keys,
            };
            (parts, true)
        }
        Err(e) => {
            if e.kind() == HrKind::NoTpm {
                tracing::info!(error = %e, "no usable TPM: software device key, master password only");
            } else {
                tracing::warn!(error = %e, "TPM probe failed: software device key, master password only");
            }
            let parts = BackendParts {
                signers: Arc::new(WinSigners::new(false, store.clone())),
                quick: Arc::new(NoQuickUnlock),
                keys,
            };
            (parts, false)
        }
    }
}

/// At start, before the backend: deletes a quick-unlock record that isn't for this boot and logon
/// session (crypto §8.3: `run\` is not a tmpfs on Windows, so a record survives logoff and reboot
/// on disk), unread; then, with a TPM, PCP keys nothing refers to any more (left by a crash, a
/// failed enrolment or an old sign-in). A key of the current device and the current record's key
/// are never touched; if the device state can't be read, signing keys are left alone.
pub fn startup_cleanup(store: &Store, boot_id: &[u8; 16], tpm: bool) {
    let keep_quick = match store.load_quick(QuickKind::Boot) {
        Ok(Some(stored)) => {
            match StoredLocalUnlock::parse(&stored, boot_id, wall_clock_ms())
                .ok()
                .and_then(|p| QuickWrap::parse(p.platform_wrap()).ok())
            {
                Some(w) => Some(w.key_name),
                None => {
                    tracing::info!("deleting a quick-unlock record from another boot or logon");
                    if let Err(e) = store.delete_quick() {
                        tracing::warn!(error = %e, "could not delete the stale quick-unlock record");
                    }
                    None
                }
            }
        }
        Ok(None) => None,
        Err(e) => {
            tracing::warn!(error = %e, "reading the quick-unlock record");
            return;
        }
    };
    if !tpm {
        return;
    }
    delete_keys(QUICK_PREFIX, is_quick_key_name, keep_quick.as_deref());
    match store.load_device() {
        Ok(Some(state)) => {
            let keep = sign_key_name(state.device_id.as_bytes());
            delete_keys(SIGN_PREFIX, is_sign_key_name, Some(&keep));
        }
        Ok(None) => delete_keys(SIGN_PREFIX, is_sign_key_name, None),
        Err(e) => {
            tracing::warn!(error = %e, "device state unreadable; PCP signing keys left alone")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (Store, std::path::PathBuf) {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "pvault-winsvc-test-{}",
            rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        (Store::new(dir.join("data"), dir.join("run")), dir)
    }

    #[test]
    fn stale_record_is_deleted_unread() {
        let (s, dir) = store();
        s.save_quick(QuickKind::Boot, b"not a record for this boot", &[0; 16])
            .unwrap();
        s.save_wrong_pins(QuickKind::Boot, 0).unwrap();
        startup_cleanup(&s, &[1; 16], false);
        assert!(s.load_quick(QuickKind::Boot).unwrap().is_none());
        assert!(s.load_wrong_pins(QuickKind::Boot).is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn end_of_logon_deletes_the_record() {
        let (s, dir) = store();
        s.save_quick(QuickKind::Boot, b"record", &[0; 16]).unwrap();
        s.save_wrong_pins(QuickKind::Boot, 2).unwrap();
        forget_quick_unlock(&s, &NoQuickUnlock);
        assert!(s.load_quick(QuickKind::Boot).unwrap().is_none());
        assert!(s.load_wrong_pins(QuickKind::Boot).is_none());
        // Nothing to delete is fine too.
        forget_quick_unlock(&s, &NoQuickUnlock);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn short_pin_is_refused_before_the_tpm() {
        let lwk = LocalWrapKey::from_secret(SecretArray::<32>::from_slice(&[0x44; 32]).unwrap());
        let e = WinQuickUnlock
            .wrap(&lwk, &SecretString::from_str_copy("12345"))
            .unwrap_err();
        assert!(
            matches!(&e, QuickUnlockError::Platform(m) if m == crate::events::WINDOWS_PIN_TOO_SHORT),
            "{e:?}"
        );
    }

    #[test]
    fn malformed_platform_wrap_is_unusable() {
        let e = WinQuickUnlock
            .unwrap(&[], &SecretString::from_str_copy("1234"))
            .unwrap_err();
        assert!(matches!(e, QuickUnlockError::Unusable), "{e:?}");
    }

    #[test]
    fn error_mapping() {
        use pvault_win::ncrypt::hr;
        let e = |h| NcryptError { op: "t", hr: h };
        assert!(matches!(
            unwrap_error(e(hr::TPM_E_PCP_AUTHENTICATION_FAILED)),
            QuickUnlockError::WrongPin
        ));
        assert!(matches!(
            unwrap_error(e(hr::TPM_20_E_LOCKOUT)),
            QuickUnlockError::LockedOut
        ));
        assert!(matches!(
            unwrap_error(e(hr::NTE_BAD_KEYSET)),
            QuickUnlockError::Unusable
        ));
        assert!(matches!(
            unwrap_error(e(0x8028_01DF)),
            QuickUnlockError::Unusable
        ));
        assert!(matches!(
            signer_error(e(hr::NTE_BAD_KEYSET)),
            SignerError::Unusable
        ));
        assert!(matches!(
            signer_error(e(0x8007_0005)),
            SignerError::Platform(_)
        ));
    }

    /// With a TPM 2.0 (skips without): the seams end to end.
    #[test]
    fn tpm_signer_and_quick_unlock() {
        if probe().is_err() {
            eprintln!("no TPM 2.0: skipped");
            return;
        }
        let (s, dir) = store();
        let signers = WinSigners::new(true, s.clone());
        let id = DeviceId::from_bytes([0x33; 16]);
        let signer = signers.generate(&id).unwrap();
        assert_eq!(signer.sign_alg(), SignAlg::P256);
        let sig = signer.sign(b"device login").unwrap();
        P256PublicKey::from_sec1_uncompressed(&signer.public_key())
            .unwrap()
            .verify(b"device login", &sig)
            .unwrap();
        signers.enrolled(&id).unwrap();
        assert!(s.load_data_file(KEY_REF).unwrap().is_some());
        signers.signed_out();
        assert!(
            !list_keys(SIGN_PREFIX)
                .unwrap()
                .contains(&sign_key_name(id.as_bytes()))
        );

        let q = WinQuickUnlock;
        let lwk = LocalWrapKey::from_secret(SecretArray::<32>::from_slice(&[0x44; 32]).unwrap());
        let good = SecretString::from_str_copy("246813");
        let w = q.wrap(&lwk, &good).unwrap();
        assert_eq!(
            q.unwrap(&w, &good).unwrap().expose_secret(),
            lwk.expose_secret()
        );
        let bad = q
            .unwrap(&w, &SecretString::from_str_copy("1357"))
            .unwrap_err();
        assert!(
            matches!(
                bad,
                QuickUnlockError::WrongPin | QuickUnlockError::LockedOut
            ),
            "{bad:?}"
        );
        q.discard();
        assert!(matches!(
            q.unwrap(&w, &good).unwrap_err(),
            QuickUnlockError::Unusable
        ));
        let _ = std::fs::remove_dir_all(dir);
    }
}
