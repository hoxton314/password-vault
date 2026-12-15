//! The TPM behind the backend's seams (feature `tpm`; needs the system tpm2-tss): a P-256
//! `DeviceSignKP` in the TPM (crypto §8.1) and PIN-sealed quick unlock (§8.3), both from
//! `pvault_native::tpm`.
//!
//! [`platform_parts`] probes the TPM at start; no TPM, or no access (not in group `tss`), means the
//! software signer and master-password-only unlock. A device keeps the kind of key it enrolled with:
//! an Ed25519 device stays software even when a TPM appears later.
//!
//! TPM commands block (a few ms to ~100 ms). Core's flows call [`DeviceSigner::sign`] synchronously
//! inside async code, so the TPM signer runs it under `tokio::task::block_in_place` on the daemon's
//! multi-threaded runtime; key creation and loading do the same. Seal and unseal already run on
//! `spawn_blocking` (the backend's quick-unlock path).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use pvault_core::client::{DeviceSigner, DeviceState};
use pvault_core::device::{LocalWrapKey, SignAlg};
use pvault_core::encoding::{AccountId, DeviceId};
use pvault_core::kdf::Kek;
use pvault_core::secret::SecretString;
use pvault_native::tpm::{
    AttestationKey, TpmApprovalKey, TpmError, TpmSigner, TpmTarget, TpmUnlockKey, UnlockPin, probe,
};

use super::seams::{
    ApprovalKeyError, ApprovalKeys, ApprovalUndo, AttestRound, AttestStart, NoApprovalKeys,
    QuickUnlock, QuickUnlockError, SecurityKeys, SignerError, SignerFactory, SoftwareSigners,
    WhichApprovalKey,
};
use super::{BackendParts, NoQuickUnlock, Store};

/// The TPM key blob in the data dir (`TPMT_PUBLIC` + SRK-encrypted private area; not secret, useless
/// on another TPM).
const KEY_BLOB: &str = "device-key.tpm";

/// The TPM approval key's blob (crypto §26.5; not secret, useless without this TPM and the PIN).
pub const APPROVAL_BLOB: &str = "approval-key.tpm";

/// A new approval key sent with a delayed `approval_key` action, unused until it is applied.
pub const APPROVAL_PENDING: &str = "approval-key.pending";

/// A D74 key upgrade sent to the server but not yet confirmed (crypto.md §25): the new key's TPM
/// blob. Becomes [`KEY_BLOB`] when the server took it.
const UPGRADE_BLOB: &str = "device-key.upgrade";

/// Runs a blocking TPM call without stalling the async runtime's other tasks.
fn blocking<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

/// The TPM signer, with its blocking calls moved off the async worker.
struct BlockingTpm(TpmSigner);

impl DeviceSigner for BlockingTpm {
    fn sign_alg(&self) -> SignAlg {
        SignAlg::P256
    }

    fn public_key(&self) -> Vec<u8> {
        self.0.public_key_bytes().to_vec()
    }

    fn sign(&self, message: &[u8]) -> pvault_core::client::Result<[u8; 64]> {
        blocking(|| DeviceSigner::sign(&self.0, message))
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

fn signer_error(e: TpmError) -> SignerError {
    match e {
        TpmError::KeyUnusable => SignerError::Unusable,
        e => SignerError::Platform(e.code().into()),
    }
}

/// The SRK name pinned in this device's TPM key blob (P3A-12), shared by the signer (which learns it
/// when it opens or makes the key) and quick unlock (which seals under that SRK only).
type SrkPin = Arc<Mutex<Option<Vec<u8>>>>;

/// TPM keys for new devices when a TPM is there; each enrolled device opens with the kind it has.
pub struct PlatformSigners {
    tpm: Option<TpmTarget>,
    store: Store,
    srk: SrkPin,
    /// Blobs of keys made for devices the server hasn't accepted yet.
    pending: Mutex<HashMap<DeviceId, Vec<u8>>>,
    /// The TPM device the probe found but couldn't open (`tpm_no_access`).
    blocked: Option<String>,
}

impl PlatformSigners {
    /// `tpm` = `None` when the probe found no usable TPM.
    pub fn new(tpm: Option<TpmTarget>, store: Store) -> Self {
        Self::with_pin(tpm, store, SrkPin::default())
    }

    fn with_pin(tpm: Option<TpmTarget>, store: Store, srk: SrkPin) -> Self {
        Self {
            tpm,
            store,
            srk,
            pending: Mutex::new(HashMap::new()),
            blocked: None,
        }
    }

    /// No usable TPM because this user can't open `path` (not in group `tss`).
    pub fn blocked(store: Store, path: String) -> Self {
        Self {
            blocked: Some(path),
            ..Self::new(None, store)
        }
    }
}

impl PlatformSigners {
    /// The TPM blob of `device_id`'s key: the pending one of a device being set up, else the
    /// stored one.
    fn device_blob(&self, device_id: &DeviceId) -> Option<Vec<u8>> {
        if let Some(b) = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(device_id)
        {
            return Some(b.clone());
        }
        self.store.load_data_file(KEY_BLOB).ok().flatten()
    }
}

impl SignerFactory for PlatformSigners {
    fn generate(&self, device_id: &DeviceId) -> Result<Arc<dyn DeviceSigner>, SignerError> {
        let Some(target) = &self.tpm else {
            return SoftwareSigners.generate(device_id);
        };
        let s = blocking(|| TpmSigner::create(target)).map_err(signer_error)?;
        *self.srk.lock().unwrap_or_else(|e| e.into_inner()) = s.srk_name();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(*device_id, s.key_blob().to_vec());
        Ok(Arc::new(BlockingTpm(s)))
    }

    fn open(&self, state: &DeviceState, kek: &Kek) -> Result<Arc<dyn DeviceSigner>, SignerError> {
        match SignAlg::from_code(state.sign_alg) {
            Ok(SignAlg::P256) => {
                let target = self.tpm.as_ref().ok_or_else(|| {
                    SignerError::Platform(
                        "this device's key is in a TPM, and no TPM is usable".into(),
                    )
                })?;
                let blob = self
                    .store
                    .load_data_file(KEY_BLOB)
                    .map_err(|e| SignerError::Platform(e.to_string()))?
                    .ok_or(SignerError::Missing)?;
                let s = blocking(|| TpmSigner::load(target, &blob)).map_err(signer_error)?;
                if s.public_key_bytes().as_slice() != state.sign_pk.as_slice() {
                    return Err(SignerError::Unusable);
                }
                *self.srk.lock().unwrap_or_else(|e| e.into_inner()) = s.srk_name();
                Ok(Arc::new(BlockingTpm(s)))
            }
            _ => SoftwareSigners.open(state, kek),
        }
    }

    fn tpm_blocked(&self) -> Option<String> {
        self.blocked.clone()
    }

    fn supports_upgrade(&self) -> bool {
        self.tpm.is_some()
    }

    fn stage_upgrade(&self, device_id: &DeviceId) -> Result<(), SignerError> {
        let blob = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(device_id)
            .cloned()
            .ok_or(SignerError::Missing)?;
        self.store
            .save_data_file(UPGRADE_BLOB, &blob)
            .map_err(|e| SignerError::Platform(e.to_string()))
    }

    fn staged_upgrade(&self) -> Result<Option<Arc<dyn DeviceSigner>>, SignerError> {
        let Some(target) = &self.tpm else {
            return Ok(None);
        };
        let Some(blob) = self
            .store
            .load_data_file(UPGRADE_BLOB)
            .map_err(|e| SignerError::Platform(e.to_string()))?
        else {
            return Ok(None);
        };
        let s = blocking(|| TpmSigner::load(target, &blob)).map_err(signer_error)?;
        Ok(Some(Arc::new(BlockingTpm(s))))
    }

    fn commit_upgrade(&self) -> Result<(), SignerError> {
        let err = |e: super::StoreError| SignerError::Platform(e.to_string());
        let blob = self
            .store
            .load_data_file(UPGRADE_BLOB)
            .map_err(err)?
            .ok_or(SignerError::Missing)?;
        self.store.save_data_file(KEY_BLOB, &blob).map_err(err)?;
        self.store.remove_data_file(UPGRADE_BLOB).map_err(err)?;
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        Ok(())
    }

    fn discard_upgrade(&self) {
        if let Err(e) = self.store.remove_data_file(UPGRADE_BLOB) {
            tracing::warn!(error = %e, "could not delete the pending device key upgrade");
        }
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    fn enrolled(&self, device_id: &DeviceId) -> Result<(), SignerError> {
        let blob = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(device_id);
        match blob {
            Some(b) => self
                .store
                .save_data_file(KEY_BLOB, &b)
                .map_err(|e| SignerError::Platform(e.to_string())),
            None => Ok(()),
        }
    }
}

/// Quick unlock with a TPM sealed object (auth value = PIN).
pub struct TpmQuickUnlock {
    target: TpmTarget,
    srk: SrkPin,
}

impl TpmQuickUnlock {
    /// Quick unlock on `target` (seals without an SRK pin; [`platform_parts`] shares the signer's).
    pub fn new(target: TpmTarget) -> Self {
        Self {
            target,
            srk: SrkPin::default(),
        }
    }
}

fn pin(p: &SecretString) -> Result<UnlockPin, QuickUnlockError> {
    UnlockPin::new(p.expose_secret().as_bytes())
        .map_err(|e| QuickUnlockError::Platform(e.to_string()))
}

/// The shortest quick-unlock PIN on a TPM whose lockout hierarchy has no password (audit run 1,
/// N3): there, anything that can talk to the TPM may reset its dictionary-attack counter, so the
/// lockout no longer bounds guessing a 4-character PIN.
pub const MIN_PIN_WITHOUT_LOCKOUT_AUTH: usize = 6;

impl QuickUnlock for TpmQuickUnlock {
    fn available(&self) -> bool {
        true
    }

    fn min_pin_chars(&self) -> usize {
        match pvault_native::tpm::da_status(&self.target) {
            // Set (the desktop: Windows-provisioned): D60's minimum.
            Ok(s) if s.lockout_auth_set => super::MIN_QUICK_PIN,
            // Not set, or unreadable (fail closed; orchestrator 2026-11-23).
            _ => MIN_PIN_WITHOUT_LOCKOUT_AUTH,
        }
    }

    fn wrap(&self, key: &LocalWrapKey, p: &SecretString) -> Result<Vec<u8>, QuickUnlockError> {
        // Seal only under the SRK pinned at enrolment, when the device key is a TPM key (P3A-12).
        let srk = self.srk.lock().unwrap_or_else(|e| e.into_inner()).clone();
        TpmUnlockKey::new(self.target.clone())
            .seal_pinned(key, &pin(p)?, srk.as_deref())
            .map_err(|e| QuickUnlockError::Platform(e.code().into()))
    }

    fn unwrap(&self, wrapped: &[u8], p: &SecretString) -> Result<LocalWrapKey, QuickUnlockError> {
        TpmUnlockKey::new(self.target.clone())
            .unseal(wrapped, &pin(p)?)
            .map_err(|e| match e {
                TpmError::WrongPin { .. } => QuickUnlockError::WrongPin,
                TpmError::LockedOut { .. } => QuickUnlockError::LockedOut,
                e if e.discards_quick_unlock() => QuickUnlockError::Unusable,
                e => QuickUnlockError::Platform(e.code().into()),
            })
    }
}

/// Probes the TPM (`/dev/tpmrm0`) and builds the parts: TPM signer + TPM quick unlock if it works,
/// else the software signer and no quick unlock. Never fails: the fallback is always usable.
pub fn platform_parts(store: &Store, keys: Arc<dyn SecurityKeys>) -> BackendParts {
    platform_parts_with_approval(store, keys).0
}

/// [`platform_parts`] plus the TPM approval key (crypto §26.5) on the same TPM, or
/// [`NoApprovalKeys`] without one.
pub fn platform_parts_with_approval(
    store: &Store,
    keys: Arc<dyn SecurityKeys>,
) -> (BackendParts, Arc<dyn ApprovalKeys>) {
    parts_for(TpmTarget::default(), store, keys)
}

/// [`platform_parts_with_approval`] for a given TPM (tests: a swtpm TCTI).
#[doc(hidden)]
pub fn parts_for(
    target: TpmTarget,
    store: &Store,
    keys: Arc<dyn SecurityKeys>,
) -> (BackendParts, Arc<dyn ApprovalKeys>) {
    match probe(&target) {
        Ok(info) => {
            tracing::info!(manufacturer = %info.manufacturer, "TPM found: TPM device key and quick unlock");
            let srk = SrkPin::default();
            let signers = Arc::new(PlatformSigners::with_pin(
                Some(target.clone()),
                store.clone(),
                srk.clone(),
            ));
            let approval = Arc::new(TpmApprovalKeys {
                target: target.clone(),
                store: store.clone(),
                signers: signers.clone(),
                srk: srk.clone(),
                staged: Mutex::new(None),
            });
            (
                BackendParts {
                    signers,
                    quick: Arc::new(TpmQuickUnlock { target, srk }),
                    keys,
                },
                approval,
            )
        }
        Err(e) => {
            if e.is_unavailable() {
                tracing::info!(
                    reason = e.code(),
                    "no usable TPM: software device key, master password only"
                );
            } else {
                tracing::warn!(error = %e, "TPM probe failed: software device key, master password only");
            }
            let signers = match &e {
                // Present but closed to this user: new devices refuse a software key unless asked.
                TpmError::NoAccess(path) => {
                    PlatformSigners::blocked(store.clone(), path.display().to_string())
                }
                _ => PlatformSigners::new(None, store.clone()),
            };
            (
                BackendParts {
                    signers: Arc::new(signers),
                    quick: Arc::new(NoQuickUnlock),
                    keys,
                },
                Arc::new(NoApprovalKeys),
            )
        }
    }
}

// --- approval key (crypto §26.5) and platform attestation (§26.11) --------------------------------

fn approval_error(e: TpmError) -> ApprovalKeyError {
    match e {
        TpmError::WrongPin { tries_left } => ApprovalKeyError::WrongPin { tries_left },
        TpmError::LockedOut { .. } => ApprovalKeyError::LockedOut,
        TpmError::PinFormat => ApprovalKeyError::PinFormat,
        TpmError::KeyUnusable => ApprovalKeyError::Unusable,
        e if e.is_unavailable() => ApprovalKeyError::Unavailable,
        e => ApprovalKeyError::Platform(e.code().into()),
    }
}

fn approval_pin(p: &SecretString) -> Result<UnlockPin, ApprovalKeyError> {
    UnlockPin::new(p.expose_secret().as_bytes()).map_err(|_| ApprovalKeyError::PinFormat)
}

/// The TPM approval key: the stored one in [`APPROVAL_BLOB`], a staged one in RAM until the server
/// registered it.
pub struct TpmApprovalKeys {
    target: TpmTarget,
    store: Store,
    signers: Arc<PlatformSigners>,
    srk: SrkPin,
    staged: Mutex<Option<TpmApprovalKey>>,
}

impl TpmApprovalKeys {
    fn stored(&self) -> Result<TpmApprovalKey, ApprovalKeyError> {
        let blob = self
            .store
            .load_data_file(APPROVAL_BLOB)
            .map_err(|e| ApprovalKeyError::Platform(e.to_string()))?
            .ok_or(ApprovalKeyError::Missing)?;
        TpmApprovalKey::load(&self.target, &blob).map_err(approval_error)
    }

    fn staged(&self) -> Option<TpmApprovalKey> {
        self.staged
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl ApprovalKeys for TpmApprovalKeys {
    fn available(&self) -> bool {
        true
    }

    fn ek_public(&self) -> Result<Vec<u8>, ApprovalKeyError> {
        pvault_native::tpm::read_ek(&self.target)
            .map(|ek| ek.ek_pub)
            .map_err(approval_error)
    }

    fn public_key(&self) -> Option<[u8; 65]> {
        self.stored().ok().map(|k| k.public_key_bytes())
    }

    fn create(&self, pin: &SecretString) -> Result<[u8; 65], ApprovalKeyError> {
        let pin = approval_pin(pin)?;
        let srk = self.srk.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let k = blocking(|| TpmApprovalKey::create(&self.target, &pin, srk.as_deref()))
            .map_err(approval_error)?;
        let pk = k.public_key_bytes();
        *self.staged.lock().unwrap_or_else(|e| e.into_inner()) = Some(k);
        Ok(pk)
    }

    fn commit(&self) -> Result<(), ApprovalKeyError> {
        let k = self
            .staged
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or(ApprovalKeyError::Missing)?;
        self.store
            .save_data_file(APPROVAL_BLOB, k.key_blob())
            .map_err(|e| ApprovalKeyError::Platform(e.to_string()))
    }

    fn discard(&self) {
        *self.staged.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn stage_pending(&self) -> Result<(), ApprovalKeyError> {
        let k = self.staged().ok_or(ApprovalKeyError::Missing)?;
        self.store
            .save_data_file(APPROVAL_PENDING, k.key_blob())
            .map_err(|e| ApprovalKeyError::Platform(e.to_string()))?;
        self.discard();
        Ok(())
    }

    fn pending_public_key(&self) -> Option<[u8; 65]> {
        let blob = self.store.load_data_file(APPROVAL_PENDING).ok().flatten()?;
        TpmApprovalKey::load(&self.target, &blob)
            .ok()
            .map(|k| k.public_key_bytes())
    }

    fn promote(&self, expected: &[u8; 65]) -> Result<(), ApprovalKeyError> {
        let err = |e: super::StoreError| ApprovalKeyError::Platform(e.to_string());
        let blob = self
            .store
            .load_data_file(APPROVAL_PENDING)
            .map_err(err)?
            .ok_or(ApprovalKeyError::Missing)?;
        // IP-9 review H1: only the key the applied action registered (these same bytes are
        // written, so the check holds for the stored blob too).
        let pk = TpmApprovalKey::load(&self.target, &blob)
            .map_err(approval_error)?
            .public_key_bytes();
        if &pk != expected {
            return Err(ApprovalKeyError::Platform(
                "the pending approval key isn't the registered one".into(),
            ));
        }
        self.store
            .save_data_file(APPROVAL_BLOB, &blob)
            .map_err(err)?;
        self.store.remove_data_file(APPROVAL_PENDING).map_err(err)
    }

    fn drop_pending(&self) {
        if let Err(e) = self.store.remove_data_file(APPROVAL_PENDING) {
            tracing::warn!(error = %e, "could not delete the pending approval key");
        }
    }

    fn stored_usable(&self) -> bool {
        match self.stored() {
            Ok(k) => !matches!(blocking(|| k.loads()), Err(TpmError::KeyUnusable)),
            Err(_) => true,
        }
    }

    fn sign(&self, message: &[u8], pin: &SecretString) -> Result<[u8; 64], ApprovalKeyError> {
        let k = self.stored()?;
        let pin = approval_pin(pin)?;
        blocking(|| k.sign(message, &pin)).map_err(approval_error)
    }

    fn sign_staged(
        &self,
        message: &[u8],
        pin: &SecretString,
    ) -> Result<[u8; 64], ApprovalKeyError> {
        let k = self.staged().ok_or(ApprovalKeyError::Missing)?;
        let pin = approval_pin(pin)?;
        blocking(|| k.sign(message, &pin)).map_err(approval_error)
    }

    fn change_pin(
        &self,
        old: &SecretString,
        new: &SecretString,
    ) -> Result<ApprovalUndo, ApprovalKeyError> {
        let k = self.stored()?;
        let (old, new) = (approval_pin(old)?, approval_pin(new)?);
        let changed = blocking(|| k.change_pin(&old, &new)).map_err(approval_error)?;
        self.store
            .save_data_file(APPROVAL_BLOB, changed.key_blob())
            .map_err(|e| ApprovalKeyError::Platform(e.to_string()))?;
        Ok(ApprovalUndo(k.key_blob().to_vec()))
    }

    fn restore(&self, undo: ApprovalUndo) -> Result<(), ApprovalKeyError> {
        self.store
            .save_data_file(APPROVAL_BLOB, &undo.0)
            .map_err(|e| ApprovalKeyError::Platform(e.to_string()))
    }

    fn attest(
        &self,
        device_id: &DeviceId,
        which: WhichApprovalKey,
    ) -> Result<Box<dyn AttestRound>, ApprovalKeyError> {
        let device_blob = self
            .signers
            .device_blob(device_id)
            .ok_or(ApprovalKeyError::Platform("no TPM device key".into()))?;
        let approval = match which {
            WhichApprovalKey::None => None,
            WhichApprovalKey::Staged => Some(self.staged().ok_or(ApprovalKeyError::Missing)?),
            WhichApprovalKey::Stored => Some(self.stored()?),
        };
        TpmAttestRound::spawn(self.target.clone(), device_blob, approval)
    }

    fn signed_out(&self) {
        self.discard();
        self.drop_pending();
        if let Err(e) = self.store.remove_data_file(APPROVAL_BLOB) {
            tracing::warn!(error = %e, "could not delete the approval key blob");
        }
    }
}

/// What the attestation thread is asked to finish with.
struct FinishMsg {
    activation: pvault_core::client::TpmActivation,
    pin: Option<SecretString>,
}

type FinishOut = Result<
    (
        Vec<u8>,
        pvault_core::client::TpmCertified,
        Option<pvault_core::client::TpmCertified>,
    ),
    ApprovalKeyError,
>;

/// An attestation round on its own thread (a TPM context isn't `Send`).
struct TpmAttestRound {
    start: AttestStart,
    to: std::sync::mpsc::Sender<FinishMsg>,
    from: std::sync::mpsc::Receiver<FinishOut>,
}

impl TpmAttestRound {
    fn spawn(
        target: TpmTarget,
        device_blob: Vec<u8>,
        approval: Option<TpmApprovalKey>,
    ) -> Result<Box<dyn AttestRound>, ApprovalKeyError> {
        let (start_tx, start_rx) = std::sync::mpsc::channel();
        let (to, finish_rx) = std::sync::mpsc::channel::<FinishMsg>();
        let (out_tx, from) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("pvault-attest".into())
            .spawn(move || {
                let (mut ak, ek) = match AttestationKey::create(&target) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = start_tx.send(Err(approval_error(e)));
                        return;
                    }
                };
                let start = ak.ak_public_area().map(|ak_public| AttestStart {
                    ek_pub: ek.ek_pub.clone(),
                    ek_cert: ek.ek_cert.clone(),
                    ak_public,
                    ek_info: ek,
                });
                if start_tx.send(start.map_err(approval_error)).is_err() {
                    return;
                }
                let Ok(msg) = finish_rx.recv() else {
                    return;
                };
                let out = (|| {
                    let secret = ak
                        .activate(
                            &msg.activation.credential_blob,
                            &msg.activation.encrypted_secret,
                        )
                        .map_err(approval_error)?;
                    let challenge = msg.activation.attestation_challenge;
                    let sign = ak
                        .certify_device_key(&device_blob, &challenge)
                        .map_err(approval_error)?;
                    let appr = match (&approval, &msg.pin) {
                        (Some(k), Some(p)) => Some(
                            ak.certify_approval_key(k, &approval_pin(p)?, &challenge)
                                .map_err(approval_error)?,
                        ),
                        (Some(_), None) => return Err(ApprovalKeyError::PinFormat),
                        (None, _) => None,
                    };
                    Ok((secret, sign, appr))
                })();
                let _ = out_tx.send(out);
            })
            .map_err(|e| ApprovalKeyError::Platform(e.to_string()))?;
        let start = start_rx
            .recv()
            .map_err(|_| ApprovalKeyError::Platform("attestation thread".into()))??;
        Ok(Box::new(Self { start, to, from }))
    }
}

impl AttestRound for TpmAttestRound {
    fn start(&self) -> &AttestStart {
        &self.start
    }

    fn finish(
        self: Box<Self>,
        activation: &pvault_core::client::TpmActivation,
        approval_pin: Option<&SecretString>,
    ) -> FinishOut {
        self.to
            .send(FinishMsg {
                activation: activation.clone(),
                pin: approval_pin.map(|p| SecretString::from_str_copy(p.expose_secret())),
            })
            .map_err(|_| ApprovalKeyError::Platform("attestation thread".into()))?;
        self.from
            .recv()
            .map_err(|_| ApprovalKeyError::Platform("attestation thread".into()))?
    }
}
