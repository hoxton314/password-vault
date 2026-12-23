//! Client API layer: the wire flows every client needs (api.md §3–§6), transport-agnostic.
//!
//! The reference implementation of every flow is `crates/pvault-server/tests/e2e.rs`. Clients bring
//! their own [`Transport`] (the Linux crates use hyper + rustls; WASM and UniFFI later bring theirs)
//! and their own [`DeviceSigner`] (TPM, Secure Enclave, or the [`SoftwareSigner`]).
//!
//! Flows are split around Argon2 and around YubiKey steps (begin → the caller runs Argon2 or CTAP →
//! finish), so a caller can run Argon2 on a blocking thread and prompt for a PIN or a touch:
//!
//! - **Before an account exists on this device** ([`Setup`]): sign-up (§3), enrolment (§4.4),
//!   recovery start/claim/finish (§4.12). Each ends in a [`Client`].
//! - **An enrolled device** ([`Client`]): pre-login and `MP` login (§4.3), quick unlock (§4.6), token
//!   refresh (§4.8), sync and verification (§5.2), items and commits with conflict handling (§5.3,
//!   §5.5), batch import (§5.6), attachments (§6), step-ups (§4.9), devices (§4.10), security keys
//!   (§4.11), kit regeneration (§4.13), `MP` change (§4.14), policy and key rotation (§4.15), restore
//!   acknowledgement (§5.2a), recovery cancel, the fork-detection head fingerprint (crypto OPEN-6),
//!   and pastes (§18, crypto §23: root grant, send, list, take, files, the vault-secret match).
//!
//! State: [`DeviceState`] is what the platform persists (non-secret, except the `KEK`-wrapped key
//! blob); everything else (session token, `KEK`, `AuthKey`, bundle, vault keys, records) lives in RAM
//! in zeroizing types and is dropped by [`Client::lock`].
//!
//! The core never reads a clock: the [`ClientConfig`] carries one (device time, ms).

mod account;
mod account_policy;
pub use account_policy::policy_claim_record;
mod attachments;
mod authenticator;
pub use authenticator::{HotpNext, MigrationApplied, OtpListEntry};
mod auth;
pub mod card;
mod ceremony;
mod corrections;
mod device;
mod device_key;
pub use device_key::{KEY_SWAP_SETTLE_MS, KeySwap, OP_CHALLENGE_TTL_MS};
mod error;
mod fingerprint;
mod hibp;
mod http;
mod icon;
pub mod identity;
mod items;
mod keyless;
mod keyring;
pub mod merge;
mod never_save;
mod passkeys;
mod pastes;
mod personal_vault;
mod recipe;
mod rescue;
mod rotation;
mod rotation_generate;
mod setup;
mod state;
mod sync;
mod template;
mod theme;
mod transport;
mod trusted_keys;
mod vault_rotation;
mod wire;

use std::sync::Arc;

pub use account::{
    MpChanged, PendingKit, PendingRestore, PendingRotation, RotationCommitted,
    key_add_stepup_target,
};
pub use attachments::PART_SIZE;
pub use attachments::UploadedAttachment;
pub use auth::{LoginChallenge, meta as server_meta};
pub use card::{CardRow, CardWrite};
pub use ceremony::credential_id_of;
pub use corrections::CorrectionWrite;
pub use device::{
    DeviceSigner, EkFingerprint, LINUX_ORIGIN, Platform, RP_ID, SignFuture, SoftwareSigner,
    WEB_ORIGIN, WINDOWS_ORIGIN, key_fingerprint_text,
};
pub use error::{ApiError, Error, Result};
pub use fingerprint::{HeadFingerprint, HeadFingerprints};
pub use hibp::{HibpRequest, hibp_retryable};
pub use icon::IconWrite;
pub use identity::{IdNumber, IdentityRow, IdentityWrite};
pub use items::{CommitNote, CommitReport, EditBase, ItemEdit, ItemPlain, MAX_PUTS_PER_COMMIT};
pub use keyless::{
    ACCOUNT_EVENTS_MAX, APPROVAL_PEER_WARNING, APPROVAL_SIG_HEADER, APPROVAL_WARNING,
    AccountEventDetail, Action, ActionDevice, ActionKind, ActionState, AndroidKeyEvidence,
    AppAttestEvidence, Approval, ApprovalDevice, ApprovalSigner, ApprovalState, Attestation,
    Confirm, ENDED_NOTICE_MS, Outcome, PeerMatch, PendingApproval, TpmActivation,
    TpmAttestationBegin, TpmCertified, TpmEvidence, ended_notices, frozen_here, is_senior,
    may_cancel,
};
pub use keyring::{
    KEYRING_SHARED_VAULT_TITLE, KeyringItem, KeyringLayout, KeyringRole, keyring_vault_title,
};
pub use passkeys::{
    PasskeyAssertion, PasskeyCreate, PasskeyCreated, PasskeyEntry, PasskeyPrepared, PasskeyTarget,
    PasskeyUndo,
};
pub use pastes::{
    DraftContent, PasteDraft, PasteList, PasteListEntry, PastePlain, PasteRootStatus,
    PasteRootWire, PasteState, PreparedPaste, UploadStep,
};
pub use personal_vault::{KEYRING_VAULT_NAME, PersonalVaultError};
pub use recipe::{RecipeRow, RecipeWrite};
pub use rescue::{
    RESCUE_COPY_MAGIC, RESCUE_COPY_MAX_BYTES, RescueCopy, RescueFactor, RescueKey, RescueSnapshot,
    RescueVault, RescuedAccount,
};
pub use rotation::MAX_DAILY_GOAL;
pub use rotation_generate::{GenerateError, GeneratedCandidate, MAX_REGENERATIONS, TypedCandidate};
pub use setup::{
    AttestChallenge, AttestPurpose, EnrolStart, Enrolment, KeylessEnrolment, RecoveryClaim, Setup,
    SignupFlow, SignupMaterial, attestation_challenge, attestation_challenge_for,
};
pub use state::{
    DEVICE_STATE_VERSION, DeviceState, HeadSummary, Record, SessionSummary, SyncReport, VaultView,
};
pub use sync::SyncRead;
pub use template::TemplateRow;
pub use transport::{MaybeSend, MaybeSync, Method, Request, Response, Transport, TransportError};
pub use trusted_keys::{
    MemoryTrustedKeyStore, RemovalProofs, TRUSTED_KEYS, TaggedTrustedKeyStore, TrustedKeyStore,
    TrustedSetBytes, action_vouches, add_trusted, insert_registered, load_trusted, own_entries,
    parse_trusted, registered_keys, retag_trusted, same_key, vetting_list,
};
pub use vault_rotation::{
    AttachmentsRetried, ProgressFn, ROTATION_MAX_BODY, ROTATION_MAX_PUTS_PER_VAULT,
    ROTATION_RETRIES, RotationAttachments, RotationProgress, SkippedAttachments, VaultKeyRotation,
    VaultKeysRotated,
};
pub use wire::{
    AccountEvent, AccountState, BackupTimes, Ceremony, CeremonyAnswer, CeremonyStatus, DeviceInfo,
    DeviceWire, HeadWire, Meta, PasteDevice, RecoveryBanner, RecoveryStarted, RegisteredKey,
    RegistrationData, SecurityKey, SessionInfo, SessionKind,
};

use state::{AccountView, SessionToken, UnlockKeys};

/// The device clock (ms since the Unix epoch).
#[cfg(not(target_arch = "wasm32"))]
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;
/// The device clock (ms since the Unix epoch).
#[cfg(target_arch = "wasm32")]
pub type Clock = Arc<dyn Fn() -> u64>;

/// Per-client settings.
#[derive(Clone)]
pub struct ClientConfig {
    /// `Pvault-Client: <platform>/<semver>` (api.md §1.4), e.g. `linux/0.3.0`.
    pub client_header: String,
    /// The device clock.
    pub clock: Clock,
}

impl ClientConfig {
    /// A config with `client_header` and `clock`.
    pub fn new(client_header: impl Into<String>, clock: Clock) -> Self {
        Self {
            client_header: client_header.into(),
            clock,
        }
    }

    pub(crate) fn now(&self) -> u64 {
        (self.clock)()
    }
}

impl core::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("client_header", &self.client_header)
            .finish_non_exhaustive()
    }
}

/// An enrolled device's client: its persisted [`DeviceState`] plus, while unlocked, the session and
/// the keys. Create one with [`Client::new`] from a stored state, or from a [`Setup`] flow.
///
/// Every method that talks to the server is `async`; on native targets the futures are `Send` when the
/// transport and the signer are (the daemon drives them on a multi-threaded runtime).
pub struct Client<T, S> {
    transport: T,
    signer: S,
    config: ClientConfig,
    device: DeviceState,
    session: Option<SessionToken>,
    keys: Option<UnlockKeys>,
    account: Option<AccountView>,
    paste: pastes::PasteSession,
    /// An armed claim of a keyless delayed action (crypto §26.3): consumed by the next device-op of
    /// that op code ([`Client::claim_action`]).
    claim: std::sync::Mutex<Vec<(crate::encoding::ActionId, crate::device::OpCode)>>,
    /// The last row-69 key replacement's settle time (device clock, ms): see
    /// [`Client::key_swap_undecided_until`].
    swap_undecided_until: Option<u64>,
    /// See [`Client::first_verified_head`].
    first_head: Option<HeadSummary>,
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// A locked client for a stored device state. `signer` must hold this device's `DeviceSignKP`
    /// (its public key must equal `device.sign_pk`).
    pub fn new(transport: T, signer: S, config: ClientConfig, device: DeviceState) -> Self {
        Self {
            transport,
            signer,
            config,
            device,
            session: None,
            keys: None,
            account: None,
            paste: pastes::PasteSession::default(),
            claim: std::sync::Mutex::new(Vec::new()),
            swap_undecided_until: None,
            first_head: None,
        }
    }

    /// The account head this device verified **first**, when it had no remembered chain state (a
    /// fresh enrolment or cleared storage, crypto §5.3): nothing on the device could tell an old,
    /// validly signed state from the current one, so the UI shows these four fields after the
    /// enrolment and the user is the only check (D105 (h)). `Some` from that first sync on, in
    /// this `Client` only (RAM; a lock keeps it); `None` before it and on a client made from a
    /// stored state that had already verified a head.
    pub fn first_verified_head(&self) -> Option<HeadSummary> {
        self.first_head
    }

    /// The persisted state. Save it after every sign-in and sync, and after paste-root calls (they
    /// raise the paste-root epoch HWM, crypto §23.5 check 6).
    pub fn device_state(&self) -> &DeviceState {
        &self.device
    }

    /// The config.
    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// The transport.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// The signer.
    pub fn signer(&self) -> &S {
        &self.signer
    }

    /// The current session, without its token.
    pub fn session(&self) -> Option<SessionSummary> {
        self.session.as_ref().map(|s| SessionSummary {
            session_id: s.session_id,
            kind: s.kind,
            token_expires_at: s.token_expires_at,
            absolute_expires_at: s.absolute_expires_at,
            account_state: s.account_state,
        })
    }

    /// Whether the vault keys are in memory (a sync has verified and opened the account).
    pub fn is_unlocked(&self) -> bool {
        self.account.is_some()
    }

    /// Whether this unlock holds the `AuthKey` (an `MP` entry; a quick unlock doesn't).
    pub fn has_auth_key(&self) -> bool {
        self.keys.as_ref().is_some_and(|k| k.auth_key.is_some())
    }

    /// Drops every secret held in RAM (session token, `KEK`, `AuthKey`, bundle, vault keys, records,
    /// pastes and the paste root) without telling the server. [`Client::lock`] also ends the session
    /// on the server.
    pub fn forget_secrets(&mut self) {
        self.session = None;
        self.keys = None;
        self.account = None;
        self.drop_paste_state();
    }

    /// Drops the keys of the unlock (`KEK`, `AuthKey`, bundle, vault keys, records) and keeps the
    /// session, without telling the server: for a call that needs only the session and the device key
    /// after the vault is closed (the web viewer's "forget this browser" revokes its own device with
    /// no key in memory). [`forget_secrets`](Self::forget_secrets) also drops the session.
    pub fn drop_keys_keep_session(&mut self) {
        self.keys = None;
        self.account = None;
        self.drop_paste_state();
    }

    /// Whether the current session holds a bearer token. A `web` session lives in the cookie and
    /// never has one (api.md §1.5, §4.16): a web client refuses a session object that carries one.
    pub fn session_has_token(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.token.is_some())
    }

    /// Forgets the session's bearer token, if any, and keeps the session: a web client that refuses
    /// a session object with a token still ends that session, with its cookie only (it never sends a
    /// token, api.md §4.16).
    pub fn discard_session_token(&mut self) {
        if let Some(s) = self.session.as_mut() {
            s.token = None;
        }
    }

    /// Carries what an earlier enrolment of this device for the same account verified into this
    /// freshly enrolled client (crypto §2.3: only "forget this server" clears it): the remembered
    /// `KdfParams` record, the verifier state (HWMs, epoch keys, `last_restore`, crypto §5.1) and the
    /// event cursor. The first sync then checks the served chain against them, so a re-enrolment is not
    /// a fresh device (§5.3 TOFU). Call it after [`Setup::enrol_finish`] and before the first sync;
    /// another account is `account_id_changed`, a client that already synced is refused.
    pub fn carry_over(&mut self, previous: &DeviceState) -> Result<()> {
        if self.account.is_some() {
            return Err(Error::Protocol("carry over after the first sync"));
        }
        let id = self.device.account_id;
        if previous.account_id != id || previous.verifier.account_id != id {
            return Err(crate::kdf::KdfError::AccountIdChanged.into());
        }
        if let Some(r) = previous.remembered()?
            && r.account_id != id
        {
            return Err(crate::kdf::KdfError::AccountIdChanged.into());
        }
        self.device.remembered_kdf = previous.remembered_kdf.clone();
        self.device.verifier = previous.verifier.clone();
        self.device.events_after = self.device.events_after.max(previous.events_after);
        self.device.remembered_policy = previous.remembered_policy.clone();
        Ok(())
    }

    /// Gives back the transport, the signer and the device state.
    pub fn into_parts(self) -> (T, S, DeviceState) {
        (self.transport, self.signer, self.device)
    }

    fn account(&self) -> Result<&AccountView> {
        self.account.as_ref().ok_or(Error::Locked)
    }

    fn keys(&self) -> Result<&UnlockKeys> {
        self.keys.as_ref().ok_or(Error::Locked)
    }

    fn auth_key(&self) -> Result<&crate::kdf::AuthKey> {
        self.keys()?
            .auth_key
            .as_ref()
            .ok_or(Error::MasterPasswordRequired)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod send_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod keyless_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod ip9_tests;
