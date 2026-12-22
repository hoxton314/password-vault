//! The platform seams the backend plugs into, each with today's implementation:
//!
//! | Seam | Today | Later |
//! |---|---|---|
//! | [`SignerFactory`] (`DeviceSignKP`, crypto §8.1) | [`SoftwareSigners`]: Ed25519 wrapped by `KEK` | the `tpm` agent's TPM P-256 signer |
//! | [`QuickUnlock`] (`DeviceUnlockKey`, crypto §8.3) | [`NoQuickUnlock`] | TPM sealed object with `PolicyAuthValue` = PIN |
//! | [`SecurityKeys`] (CTAP2, D52) | [`NoSecurityKeys`]; with feature `ctap`, `backend::ctap::CtapKeys` (libfido2) | Windows: `pvault-winsvc`'s `keys.rs` (webauthn.dll) |
//! | [`FingerprintReader`] (D114, `docs/spec/fingerprint.md`) | none unless [`set_fingerprint_reader`](super::DaemonBackend::set_fingerprint_reader): Linux's `fprintd` module | |
//!
//! The core does the crypto around each seam (the `KEK`-wrapped seed, the local blob, the ceremony
//! checks); a seam only does what needs the hardware.

use std::sync::Arc;

use pvault_core::client::{DeviceSigner, DeviceState, Error as ClientError, SoftwareSigner};
use pvault_core::device::{LocalWrapKey, SignAlg};
use pvault_core::encoding::DeviceId;
use pvault_core::kdf::Kek;
use pvault_core::rng::OsRng;
use pvault_core::secret::SecretString;

// --- device signing key -------------------------------------------------------------------------

/// Why a device key could not be made or opened. Never carries key material.
#[derive(Debug, thiserror::Error)]
pub enum SignerError {
    /// The stored key doesn't open with this `KEK` (wrong master password, or the master password
    /// changed on another device: the device must enrol again, crypto §8.1).
    #[error("the device key does not open with this master password")]
    WrongKek,
    /// No stored key for this device (the state file has no key blob, or the TPM object is gone).
    #[error("no device key stored")]
    Missing,
    /// The platform failed (TPM error, …).
    #[error("device key: {0}")]
    Platform(String),
    /// The stored key can't be used any more (the TPM was cleared, or this is another TPM): the
    /// device must be signed in (enrolled) again.
    #[error("the device key is unusable (TPM cleared?); sign this device in again")]
    Unusable,
}

/// Makes and opens this device's `DeviceSignKP`.
pub trait SignerFactory: Send + Sync + 'static {
    /// A new key for a device that signs up, enrols or recovers. `device_id` is the new device's id.
    fn generate(&self, device_id: &DeviceId) -> Result<Arc<dyn DeviceSigner>, SignerError>;

    /// The key of an enrolled device. `kek` is this unlock's `KEK` (the software key is wrapped by it;
    /// a TPM key ignores it). Called before the server is contacted, so a wrong `MP` is caught here
    /// for the software key.
    fn open(&self, state: &DeviceState, kek: &Kek) -> Result<Arc<dyn DeviceSigner>, SignerError>;

    /// The server accepted device `device_id` (sign-up, enrolment or recovery finished): persist
    /// whatever [`SignerFactory::generate`] made for it (the TPM key blob). Called before the
    /// device state is saved.
    fn enrolled(&self, _device_id: &DeviceId) -> Result<(), SignerError> {
        Ok(())
    }

    /// A TPM device this user can't open (the path), when there is one: new devices then refuse
    /// to make a software key unless asked to (owner decision 2026-11-24, D74). `None`: a usable
    /// TPM, or none at all.
    fn tpm_blocked(&self) -> Option<String> {
        None
    }

    // --- D74: in-place key upgrade (crypto.md §25) ---------------------------------------------

    /// Whether this platform can move a software device key to a hardware key in place (checked
    /// before any key is made, so no orphaned platform key is left behind).
    fn supports_upgrade(&self) -> bool {
        false
    }

    /// Writes the key [`SignerFactory::generate`] just made for `device_id` to the data dir as a
    /// **pending upgrade** (`device-key.upgrade`), before the request goes to the server: if the
    /// answer is lost, the next master-password unlock finds it there
    /// ([`SignerFactory::staged_upgrade`]). Only platforms with hardware keys have one.
    fn stage_upgrade(&self, _device_id: &DeviceId) -> Result<(), SignerError> {
        Err(SignerError::Platform("no hardware device key here".into()))
    }

    /// The pending upgrade's key, if one is staged.
    fn staged_upgrade(&self) -> Result<Option<Arc<dyn DeviceSigner>>, SignerError> {
        Ok(None)
    }

    /// The server accepted the staged key: it becomes this device's key (`device-key.tpm`).
    fn commit_upgrade(&self) -> Result<(), SignerError> {
        Ok(())
    }

    /// The server didn't take the staged key: forget it.
    fn discard_upgrade(&self) {}

    /// This device signed out (the local wipe, data-model §7): delete platform keys the data-dir
    /// wipe doesn't reach (Windows keeps its PCP keys in the user's key store). Best effort. The
    /// default does nothing (Linux's TPM key blob is a data-dir file, wiped with the rest).
    fn signed_out(&self) {}
}

/// The Ed25519 software key (crypto §8.1 "Linux without TPM"): its seed is kept only wrapped by `KEK`
/// in the device state (`device_key_blob`), which the core writes at every sign-in.
#[derive(Debug, Default, Clone, Copy)]
pub struct SoftwareSigners;

impl SignerFactory for SoftwareSigners {
    fn generate(&self, _device_id: &DeviceId) -> Result<Arc<dyn DeviceSigner>, SignerError> {
        SoftwareSigner::generate(&mut OsRng)
            .map(|s| Arc::new(s) as Arc<dyn DeviceSigner>)
            .map_err(|e| SignerError::Platform(e.code().into()))
    }

    fn open(&self, state: &DeviceState, kek: &Kek) -> Result<Arc<dyn DeviceSigner>, SignerError> {
        let blob = state
            .device_key_blob
            .as_deref()
            .ok_or(SignerError::Missing)?;
        let s = SoftwareSigner::unwrap(blob, kek, &state.account_id, &state.device_id).map_err(
            |e| match e.code() {
                "decrypt_failed" => SignerError::WrongKek,
                c => SignerError::Platform(c.into()),
            },
        )?;
        if s.public_key() != state.sign_pk {
            return Err(SignerError::Platform(
                "stored key does not match the device".into(),
            ));
        }
        Ok(Arc::new(s))
    }
}

/// The signer the daemon's [`Client`](pvault_core::client::Client) holds: the device's public key
/// always, the key itself once opened. A locked placeholder (before `MP` entry) refuses to sign; the
/// pre-login needs no signature.
#[derive(Clone)]
pub struct DaemonSigner {
    alg: SignAlg,
    public: Vec<u8>,
    key: Option<Arc<dyn DeviceSigner>>,
}

impl DaemonSigner {
    /// A signer that can sign.
    pub fn new(key: Arc<dyn DeviceSigner>) -> Self {
        Self {
            alg: key.sign_alg(),
            public: key.public_key(),
            key: Some(key),
        }
    }

    /// The placeholder for `state` (public key only).
    pub fn placeholder(state: &DeviceState) -> Self {
        Self {
            alg: SignAlg::from_code(state.sign_alg).unwrap_or(SignAlg::Ed25519),
            public: state.sign_pk.clone(),
            key: None,
        }
    }
}

impl std::fmt::Debug for DaemonSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonSigner")
            .field("alg", &self.alg)
            .field("open", &self.key.is_some())
            .finish_non_exhaustive()
    }
}

impl DeviceSigner for DaemonSigner {
    fn sign_alg(&self) -> SignAlg {
        self.alg
    }

    fn public_key(&self) -> Vec<u8> {
        self.public.clone()
    }

    fn sign(&self, message: &[u8]) -> pvault_core::client::Result<[u8; 64]> {
        self.key
            .as_ref()
            .ok_or_else(|| ClientError::Signer("device key not opened".into()))?
            .sign(message)
    }

    fn wrapped_for_storage(
        &self,
        kek: &Kek,
        account_id: &pvault_core::encoding::AccountId,
        device_id: &DeviceId,
    ) -> pvault_core::client::Result<Option<Vec<u8>>> {
        match &self.key {
            Some(k) => k.wrapped_for_storage(kek, account_id, device_id),
            None => Ok(None),
        }
    }
}

// --- quick unlock -------------------------------------------------------------------------------

/// Why quick unlock failed. Never carries the PIN.
#[derive(Debug, thiserror::Error)]
pub enum QuickUnlockError {
    /// Wrong PIN (the TPM counts it against its dictionary-attack lockout).
    #[error("wrong PIN")]
    WrongPin,
    /// The TPM is in dictionary-attack lockout: use the master password.
    #[error("too many wrong PINs; use the master password")]
    LockedOut,
    /// The sealed object can't be used any more (TPM cleared, damaged record): drop it.
    #[error("the quick-unlock record is unusable")]
    Unusable,
    /// No TPM, or it failed.
    #[error("quick unlock: {0}")]
    Platform(String),
}

/// The platform half of crypto §8.3: wraps the 32 B `LocalWrapKey` with the `DeviceUnlockKey`
/// (TPM sealed object, auth value = PIN). The core makes `LocalWrapKey`, seals `KEK` with it, and
/// checks the boot id and `not_after_ms`; the daemon stores the record in `$XDG_RUNTIME_DIR/pvault/`.
pub trait QuickUnlock: Send + Sync + 'static {
    /// Whether this machine can do it (a TPM is there).
    fn available(&self) -> bool;
    /// `platform_wrap(LocalWrapKey)` under `pin`. Must not be empty.
    fn wrap(&self, key: &LocalWrapKey, pin: &SecretString) -> Result<Vec<u8>, QuickUnlockError>;
    /// Unwraps what [`QuickUnlock::wrap`] made.
    fn unwrap(&self, wrapped: &[u8], pin: &SecretString) -> Result<LocalWrapKey, QuickUnlockError>;

    /// The shortest PIN a new record may be sealed under (D60: 4). A platform whose TPM lockout
    /// can be reset without a password asks for more (audit run 1, N3). Blocking.
    fn min_pin_chars(&self) -> usize {
        super::MIN_QUICK_PIN
    }

    /// The quick-unlock record was deleted (turned off, too many wrong PINs, expired, unusable,
    /// sign-out): drop the platform key behind it, if the platform keeps one (Windows' PCP key).
    /// Best effort. The default does nothing (Linux's sealed object lives only in the record).
    fn discard(&self) {}
}

/// No quick unlock (no TPM, crypto §8.3 "Linux, no TPM"): the master password every time.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoQuickUnlock;

impl QuickUnlock for NoQuickUnlock {
    fn available(&self) -> bool {
        false
    }

    fn wrap(&self, _key: &LocalWrapKey, _pin: &SecretString) -> Result<Vec<u8>, QuickUnlockError> {
        Err(QuickUnlockError::Platform(
            "no TPM support in this build".into(),
        ))
    }

    fn unwrap(
        &self,
        _wrapped: &[u8],
        _pin: &SecretString,
    ) -> Result<LocalWrapKey, QuickUnlockError> {
        Err(QuickUnlockError::Platform(
            "no TPM support in this build".into(),
        ))
    }
}

// --- security keys ------------------------------------------------------------------------------

/// Why a security-key operation failed. Never carries the PIN.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// Wrong FIDO2 PIN; the daemon asks again.
    #[error("wrong security key PIN")]
    WrongPin {
        /// Retries left, if the key said.
        attempts_left: Option<u8>,
    },
    /// The PIN is blocked (too many wrong PINs).
    #[error("the security key PIN is blocked")]
    PinBlocked,
    /// No security key plugged in.
    #[error("no security key found")]
    NoDevice,
    /// The user didn't touch the key in time, or the key refused.
    #[error("security key: timed out or refused")]
    Timeout,
    /// An approval touch ([`SecurityKeys::approve_with_touch`]) without a PIN can't work for these
    /// credentials (credProtect 3 hides them from a user-presence-only request): ask the PIN and
    /// call again with it.
    #[error("the security key needs its PIN for this")]
    PinRequired,
    /// The key has no FIDO2 PIN set (D52 needs user verification by PIN).
    #[error("the security key has no PIN set; set one first")]
    PinNotSet,
    /// The plugged-in key holds none of the account's credentials (another key).
    #[error("this security key is not registered to the account")]
    NoCredentials,
    /// A registration went to a key that is already registered to the account (CTAP2
    /// `CREDENTIAL_EXCLUDED`): another key must be used.
    #[error(
        "this security key is already registered to your account; use the new key (with several \
         plugged in, touch the new one)"
    )]
    AlreadyRegistered,
    /// Anything else (libfido2 error text, no secrets).
    #[error("security key: {0}")]
    Other(String),
}

/// A D46 approval (ssh signature, Secret Service access, TM-R40): one touch on one of the
/// account's registered keys, checked locally. Nothing goes to the server: the touch only proves
/// that a person is at the machine with the key, which a same-uid process can't fake.
#[derive(Debug, Clone)]
pub struct TouchApproval {
    /// The relying party id ([`pvault_core::client::RP_ID`]).
    pub rp_id: String,
    /// The account's registered credentials (`allowCredentials`); only these keys may answer.
    pub credential_ids: Vec<Vec<u8>>,
    /// A fresh random challenge for this approval.
    pub challenge: [u8; 32],
    /// The `clientDataJSON.origin` ([`Platform::ceremony_origin`]).
    ///
    /// [`Platform::ceremony_origin`]: pvault_core::client::Platform::ceremony_origin
    pub origin: String,
    /// This device's local approval keys for the account's current keys (crypto.md §8.4): their
    /// credential ids under [`APPROVAL_RP_ID`]. A touch on one of them approves without the PIN.
    ///
    /// [`APPROVAL_RP_ID`]: pvault_core::device::approval::APPROVAL_RP_ID
    pub approval_ids: Vec<Vec<u8>>,
    /// After a PIN approval, also make an approval key on that security key (one more touch) so
    /// the next approvals need only a touch.
    pub create_approval_key: bool,
}

/// What answered a [`SecurityKeys::approve_with_touch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TouchOutcome {
    /// One of [`TouchApproval::approval_ids`] signed with a touch (no PIN). The daemon checks the
    /// signature over the challenge and the counter (core `verify_approval_assertion`); nothing is
    /// approved before that.
    ApprovalKey {
        /// Which approval key.
        credential_id: Vec<u8>,
        /// `authenticatorData` as signed.
        authenticator_data: Vec<u8>,
        /// The ES256 signature (DER).
        signature: Vec<u8>,
    },
    /// One of [`TouchApproval::credential_ids`] answered with UV (PIN + touch).
    Verified {
        /// Which server credential.
        server_credential_id: Vec<u8>,
        /// The approval key made on the same security key, if asked for and made.
        created: Option<NewApprovalKey>,
        /// When the approving assertion completed, before the approval key was made (a second
        /// touch). `None` = unknown: the daemon then takes the moment the call returned.
        approved_at: Option<std::time::Instant>,
    },
}

/// A local approval key just made on a security key (to store, signed by the device key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewApprovalKey {
    /// Its credential id.
    pub credential_id: Vec<u8>,
    /// Its ES256 public key, 65 B uncompressed SEC1.
    pub public_key: Vec<u8>,
    /// The counter at creation.
    pub sign_count: u32,
}

/// CTAP2 ceremonies on a plugged-in security key (api.md §2, §4.5; D52). Blocking calls: the daemon
/// runs them on a blocking thread while it shows a [`TouchSecurityKey`] prompt.
///
/// `options` is the server's `PublicKeyCredential{Creation,Request}Options` JSON (`toJSON` form);
/// `origin` is the `clientDataJSON.origin` to write ([`Platform::ceremony_origin`]); the result is
/// the credential in `toJSON()` form. Registrations use UV/PIN and credProtect 3 (D52).
///
/// [`TouchSecurityKey`]: pvault_native::ipc::PromptKind::TouchSecurityKey
/// [`Platform::ceremony_origin`]: pvault_core::client::Platform::ceremony_origin
pub trait SecurityKeys: Send + Sync + 'static {
    /// `makeCredential`.
    fn register(
        &self,
        options: &serde_json::Value,
        origin: &str,
        pin: &SecretString,
    ) -> Result<serde_json::Value, KeyError>;
    /// `getAssertion`.
    fn assert(
        &self,
        options: &serde_json::Value,
        origin: &str,
        pin: &SecretString,
    ) -> Result<serde_json::Value, KeyError>;

    /// The D46 approval touch. Blocking, like the others.
    ///
    /// `pin` = `None`: user presence only, a touch on one of `request.approval_ids` (local
    /// approval keys, credProtect 2) over `request.challenge` → [`TouchOutcome::ApprovalKey`]. If
    /// no plugged-in key holds one (or there are none), answer [`KeyError::PinRequired`]; the
    /// daemon then asks the PIN and calls again with `Some(pin)`: a UV assertion on one of
    /// `request.credential_ids` (credProtect 3 server credentials) → [`TouchOutcome::Verified`],
    /// plus a new approval key when `request.create_approval_key` is set.
    fn approve_with_touch(
        &self,
        request: &TouchApproval,
        pin: Option<&SecretString>,
    ) -> Result<TouchOutcome, KeyError> {
        let _ = (request, pin);
        Err(KeyError::Other(
            "security key support is not built in yet".into(),
        ))
    }

    /// The PIN retries the plugged-in key has left (CTAP2 `getPinRetries`), if it says. The daemon
    /// asks before every PIN prompt: at 3 or fewer the user must confirm first, at 0 it stops
    /// (P3B-3). `Ok(None)` = unknown. Blocking, like the others.
    fn pin_retries(&self) -> Result<Option<u8>, KeyError> {
        Ok(None)
    }

    /// Whether a security key is plugged in now (`None`: can't tell). Used while an approval
    /// waits for one to be inserted ([`KeyError::NoDevice`]). Blocking, like the others.
    fn key_present(&self) -> Option<bool> {
        None
    }

    /// How many security keys are plugged in now (`None`: can't tell). With more than one, a
    /// ceremony's touch prompt says the first touch only picks the key. Blocking, like the others.
    fn key_count(&self) -> Option<usize> {
        None
    }

    /// Whether the platform asks the PIN itself (Windows: `webauthn.dll`'s own dialog asks the PIN
    /// and the touch, and this process never sees the PIN). Then the daemon asks no PIN and no
    /// retries: [`register`](Self::register) / [`assert`](Self::assert) get an empty PIN, and
    /// after [`KeyError::PinRequired`] [`approve_with_touch`](Self::approve_with_touch) is called
    /// again with an empty `Some(pin)`, meaning "the UV path".
    fn platform_collects_pin(&self) -> bool {
        false
    }

    /// The daemon gave up on the blocking call now running (timeout, the user cancelled in the
    /// UI, the requester went away): stop it if the platform can (Windows closes its dialog,
    /// Linux tells the key: `pvault_native::ctap::Ctap::cancel`), so that it doesn't take the touch
    /// of a later request. Called from an async thread; must not block. The default does nothing.
    fn cancel(&self) {}

    /// These keys for one blocking call, so that [`cancel`](Self::cancel) on the result ends that
    /// call only and no other caller's (a sign-in waiting for its touch while an approval is
    /// denied). `None` (the default): the platform has one cancel for all.
    fn for_one(&self) -> Option<Arc<dyn SecurityKeys>> {
        None
    }
}

/// No CTAP support built in yet: every ceremony fails with a clear message.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoSecurityKeys;

impl SecurityKeys for NoSecurityKeys {
    fn register(
        &self,
        _options: &serde_json::Value,
        _origin: &str,
        _pin: &SecretString,
    ) -> Result<serde_json::Value, KeyError> {
        Err(KeyError::Other(
            "security key support is not built in yet".into(),
        ))
    }

    fn assert(
        &self,
        _options: &serde_json::Value,
        _origin: &str,
        _pin: &SecretString,
    ) -> Result<serde_json::Value, KeyError> {
        Err(KeyError::Other(
            "security key support is not built in yet".into(),
        ))
    }
}

// --- fingerprint reader (D114) -------------------------------------------------------------------

/// What a fingerprint verification reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerprintEvent {
    /// The reader is claimed and waits for a finger (once per verification).
    Ready,
    /// The scan wasn't usable; it waits for the finger again. Not a try.
    ScanAgain,
    /// The finger didn't match; it waits for another one.
    NoMatch,
    /// The finger matched, at this instant. The verification is over.
    Match(std::time::Instant),
}

/// The platform's fingerprint reader, for one prompt at a time (`docs/spec/fingerprint.md` §4). It
/// answers match or no match for the user this daemon runs as; whether a match counts is the
/// daemon's decision (§1), made before it is started.
pub trait FingerprintReader: Send + Sync + 'static {
    /// Starts a verification and returns at once. The events arrive on the receiver, which ends
    /// when there is no usable reader (any more). **Dropping the receiver** ends the
    /// verification and releases the reader.
    fn start(&self) -> tokio::sync::mpsc::UnboundedReceiver<FingerprintEvent>;
}

// --- approval key (crypto §26.5) -----------------------------------------------------------------

/// Why the approval key couldn't be used. Never carries the PIN or key material.
#[derive(Debug, thiserror::Error)]
pub enum ApprovalKeyError {
    /// No TPM here (or none this user can open): no approval key; approvals use the master password.
    #[error("no TPM approval key on this device")]
    Unavailable,
    /// This device has no approval key yet.
    #[error("this device has no approval key")]
    Missing,
    /// The PIN is wrong; the TPM counted it.
    #[error("wrong PIN")]
    WrongPin {
        /// Wrong PINs the TPM takes before its lockout, if it says.
        tries_left: Option<u32>,
    },
    /// The TPM's dictionary-attack lockout is on.
    #[error("too many wrong PINs: the TPM is locked out for now")]
    LockedOut,
    /// The PIN doesn't meet the length rules.
    #[error("the PIN must be 4 to 32 characters")]
    PinFormat,
    /// The key can't be used any more (the TPM was cleared): make a new one.
    #[error("the approval key is unusable (TPM cleared?)")]
    Unusable,
    /// Anything else from the platform.
    #[error("approval key: {0}")]
    Platform(String),
}

/// What the TPM produced for a platform attestation (crypto §26.11), before the server's answer.
#[derive(Debug, Clone)]
pub struct AttestStart {
    /// The EK's `TPMT_PUBLIC`.
    pub ek_pub: Vec<u8>,
    /// The EK certificate from NV, if the TPM keeps one.
    pub ek_cert: Option<Vec<u8>>,
    /// The AK's `TPMT_PUBLIC`.
    pub ak_public: Vec<u8>,
    /// The EK as `pvault_native` describes it, for the vendor fetch (`tpm` builds only).
    #[cfg(feature = "tpm")]
    pub ek_info: pvault_native::tpm::EkInfo,
}

/// One attestation round on its own TPM connection (a TPM context isn't `Send`, so the platform
/// keeps it on a thread of its own).
pub trait AttestRound: Send {
    /// What row 68 needs.
    fn start(&self) -> &AttestStart;
    /// `TPM2_ActivateCredential` on row 68's answer and `TPM2_Certify` of the device key (and of
    /// the approval key, with `approval_pin`, when one is registered in the same request). Returns
    /// `(activation secret, device key certify, approval key certify)`. Blocking.
    #[allow(clippy::type_complexity)]
    fn finish(
        self: Box<Self>,
        activation: &pvault_core::client::TpmActivation,
        approval_pin: Option<&SecretString>,
    ) -> Result<
        (
            Vec<u8>,
            pvault_core::client::TpmCertified,
            Option<pvault_core::client::TpmCertified>,
        ),
        ApprovalKeyError,
    >;
}

/// This device's `ApprovalSignKP` (crypto §26.5) and its platform attestation (§26.11). Every
/// method that uses the key takes the PIN; the TPM checks it. Blocking calls.
pub trait ApprovalKeys: Send + Sync + 'static {
    /// A TPM approval key can be made here.
    fn available(&self) -> bool {
        false
    }

    /// The registered (stored) key's public key, if this device has one.
    fn public_key(&self) -> Option<[u8; 65]> {
        None
    }

    /// Makes a new key with `pin`, **staged**: used by [`sign_staged`](Self::sign_staged) and the
    /// attestation until [`commit`](Self::commit) (after the server registered it) or
    /// [`discard`](Self::discard).
    fn create(&self, _pin: &SecretString) -> Result<[u8; 65], ApprovalKeyError> {
        Err(ApprovalKeyError::Unavailable)
    }

    /// The staged key becomes this device's approval key.
    fn commit(&self) -> Result<(), ApprovalKeyError> {
        Err(ApprovalKeyError::Unavailable)
    }

    /// Forgets the staged key.
    fn discard(&self) {}

    /// The staged key was sent with a delayed `approval_key` action (keyless, crypto §26.3): keep
    /// it on disk as **pending**, unused until the action is applied ([`promote`](Self::promote)).
    fn stage_pending(&self) -> Result<(), ApprovalKeyError> {
        Err(ApprovalKeyError::Unavailable)
    }

    /// The pending key's public key, if one waits for its action.
    fn pending_public_key(&self) -> Option<[u8; 65]> {
        None
    }

    /// The pending key's action was applied: it becomes this device's approval key, if its public
    /// key is `expected` (the action's `approval_pk`, IP-9 review H1); else nothing changes.
    fn promote(&self, _expected: &[u8; 65]) -> Result<(), ApprovalKeyError> {
        Err(ApprovalKeyError::Unavailable)
    }

    /// The pending key's action ended otherwise (cancelled, superseded, expired): forget it.
    fn drop_pending(&self) {}

    /// Whether the stored key still loads on this TPM (`false` after a TPM clear: a new key
    /// replaces it). `true` when there is none or it can't be told.
    fn stored_usable(&self) -> bool {
        true
    }

    /// Signs with the stored key (the per-use check: the TPM wants the PIN).
    fn sign(&self, _message: &[u8], _pin: &SecretString) -> Result<[u8; 64], ApprovalKeyError> {
        Err(ApprovalKeyError::Unavailable)
    }

    /// Signs with the staged key.
    fn sign_staged(
        &self,
        _message: &[u8],
        _pin: &SecretString,
    ) -> Result<[u8; 64], ApprovalKeyError> {
        Err(ApprovalKeyError::Unavailable)
    }

    /// Changes the stored key's PIN (`TPM2_ObjectChangeAuth`, same public key) and saves the new
    /// blob. Returns the previous one, which still loads with the old PIN, for
    /// [`restore`](Self::restore) (crypto §26.5.1, "Change PIN" step 3 failing).
    fn change_pin(
        &self,
        _old: &SecretString,
        _new: &SecretString,
    ) -> Result<ApprovalUndo, ApprovalKeyError> {
        Err(ApprovalKeyError::Unavailable)
    }

    /// Puts back the key [`change_pin`](Self::change_pin) replaced (its old PIN again).
    fn restore(&self, _undo: ApprovalUndo) -> Result<(), ApprovalKeyError> {
        Err(ApprovalKeyError::Unavailable)
    }

    /// Checks `pin` with the stored key (crypto §26.5.1, before a quick-unlock seal): one
    /// signature over a fresh local `approval-touch` challenge (never sent), verified under the
    /// stored public key, then dropped. The TPM counts a wrong PIN.
    fn check_pin(&self, pin: &SecretString) -> Result<(), ApprovalKeyError> {
        use pvault_core::rng::SecureRng;
        let public = self.public_key().ok_or(ApprovalKeyError::Missing)?;
        let pk = pvault_core::device::P256PublicKey::from_sec1_uncompressed(&public)
            .map_err(|_| ApprovalKeyError::Platform("approval key".into()))?;
        let challenge = pvault_core::rng::OsRng
            .array::<32>()
            .map_err(|_| ApprovalKeyError::Platform("rng".into()))?;
        let msg = pvault_core::device::approval::approval_client_data_hash(&challenge);
        let sig = self.sign(&msg, pin)?;
        pk.verify(&msg, &sig).map_err(|_| {
            ApprovalKeyError::Platform("the approval signature does not verify".into())
        })
    }

    /// The TPM endorsement key's marshalled `TPMT_PUBLIC` (row 68's `ek_pub`), for
    /// `pvault device ek-fingerprint` (crypto §26.11 GAP-ATT-3 (a), D100 F3). Blocking.
    fn ek_public(&self) -> Result<Vec<u8>, ApprovalKeyError> {
        Err(ApprovalKeyError::Unavailable)
    }

    /// Starts an attestation of `device_id`'s TPM device key (the pending key of a device being set
    /// up, else the stored one) and, at finish, of the approval key `approval` names.
    fn attest(
        &self,
        _device_id: &DeviceId,
        _approval: WhichApprovalKey,
    ) -> Result<Box<dyn AttestRound>, ApprovalKeyError> {
        Err(ApprovalKeyError::Unavailable)
    }

    /// This device signed out: forget the key (best effort).
    fn signed_out(&self) {}
}

/// The approval key's blob from before a PIN change ([`ApprovalKeys::change_pin`]): opaque, not
/// secret (a TPM private area under the SRK, still bound to the old PIN).
pub struct ApprovalUndo(pub Vec<u8>);

/// Which approval key an attestation certifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhichApprovalKey {
    /// None (the device key only).
    None,
    /// The staged one (being registered by this request).
    Staged,
    /// The stored one (row 69 of a device that has one).
    Stored,
}

/// No TPM: no approval key; approvals and cancels use the master password (crypto §26.5).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoApprovalKeys;

impl ApprovalKeys for NoApprovalKeys {}
