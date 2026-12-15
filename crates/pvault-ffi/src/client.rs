//! [`VaultClient`]: an enrolled device. Unlock (master password or quick unlock), sync, lock, and
//! the persisted `DeviceState`; items in `client_items`, account operations in `client_account`.
//!
//! **Concurrency.** One core client behind a tokio mutex; every call runs on the crate runtime and
//! holds it for its duration (calls are serialised). [`VaultClient::lock`] bumps a generation that
//! every running call watches: the call is dropped at its next await point, then the lock wipes
//! the keys. Persist the state whenever [`VaultClient::take_device_state_update`] returns one.
//!
//! **Abandoned unlocks** (review P78A-7). An unlock whose caller goes away (a cancelled coroutine,
//! a dropped future) must not leave keys in RAM that nobody knows about: the unlock-type calls run
//! through [`VaultClient::op_unlock`], whose drop guard cancels the task and wipes whatever that
//! unlock left behind, unless a newer unlock has taken over since.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard as StdGuard};

use pvault_core::client::{
    Client, DeviceState, EditBase, PendingKit, PendingRestore, SessionKind, SyncReport,
};
use pvault_core::device::{SignAlg, boot_marker};
use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::import::ImportPlan;
use pvault_core::kdf::{KdfNotice, Kek, check_prelogin, derive_auth_key_and_kek};
use tokio::sync::{Mutex, OwnedMutexGuard, watch};

use crate::error::{PvaultError, Result};
use crate::local_unlock::{self, boot_id};
use crate::runtime;
use crate::sensitive::{GateState, SensitivePurpose};
use crate::signer::{DeviceKey, ForeignSigner, LocalKeyWrapper};
use crate::transport::{AnyTransport, ClientInfo, Endpoint, wall_clock_ms};
use crate::types::{
    AccountEventInfo, ChainEventInfo, RecoveryBannerInfo, ServerMeta, secret_string,
};

pub(crate) type CoreClient = Client<AnyTransport, ForeignSigner>;

/// The local copy of the D22 limit when the account policy isn't known yet (crypto §8.3): 14 days.
const DEFAULT_MP_MAX_AGE_MS: u64 = 14 * 24 * 3600 * 1000;
/// Edit bases kept for open editors (api.md §5.5; [`VaultClient::begin_edit`]). A base holds the
/// item's decrypted plaintext, so only a few, only while an editor is open, never for a sensitive
/// item (review P78A-8, crypto §10/§11).
const MAX_BASES: usize = 4;

/// Everything a [`VaultClient`] holds; the secrets in it are dropped by [`Inner::forget`].
pub(crate) struct Inner {
    pub client: CoreClient,
    /// This unlock's `KEK` (master password or quick unlock): seals the quick-unlock record and
    /// checks a master password typed again (D24).
    pub kek: Option<Kek>,
    /// When the master password was entered in this unlock (wall clock, ms).
    pub mp_entered_ms: Option<u64>,
    /// Last successful sync (ms).
    pub synced_ms: Option<u64>,
    /// The device state as last handed to the app.
    pub persisted: Vec<u8>,
    /// Edit bases of open editors (item, revision, base): non-sensitive items only.
    pub bases: VecDeque<(ItemId, u64, EditBase)>,
    /// The D24 gate (shared with [`VaultClient`] for the calls that don't need the client).
    pub gate: Arc<StdMutex<GateState>>,
    /// Which unlock call the current unlock state belongs to (see [`VaultClient::op_unlock`]).
    pub unlock_ticket: Option<u64>,
    /// Planned imports by id.
    pub imports: HashMap<u64, (VaultId, ImportPlan)>,
    /// A kit made by `prepare_kit_regen`, until committed.
    pub pending_kit: Option<PendingKit>,
    /// A restore prepared by `prepare_restore`, until acknowledged.
    pub pending_restore: Option<PendingRestore>,
    /// A passkey made by `passkey_create_prepare`, until committed or discarded (it holds the new
    /// private key; review P78D-3).
    pub passkey_pending: Option<crate::passkeys::PendingPasskey>,
    /// Item icon writes through this client (data-model §17): one per item per minute, a small
    /// global cap.
    pub icon_limiter: pvault_core::icon::IconRateLimiter,
}

impl Inner {
    /// Drops this crate's copies of secrets (the core client keeps its own until `lock`).
    pub(crate) fn forget_local(&mut self) {
        self.kek = None;
        self.mp_entered_ms = None;
        self.unlock_ticket = None;
        gate(&self.gate).clear();
        self.bases.clear();
        self.imports.clear();
        self.pending_kit = None;
        self.pending_restore = None;
        self.passkey_pending = None;
    }

    /// Drops every secret in RAM without telling the server.
    pub(crate) fn forget(&mut self) {
        self.forget_local();
        self.client.forget_secrets();
    }

    /// Keeps `base` for an open editor of `id` (replacing an older one of the same item).
    pub(crate) fn remember_base(&mut self, id: ItemId, revision: u64, base: EditBase) {
        self.bases.retain(|(i, _, _)| *i != id);
        self.bases.push_back((id, revision, base));
        if self.bases.len() > MAX_BASES {
            self.bases.pop_front();
        }
    }

    /// Drops the edit base of `id`, if any.
    pub(crate) fn drop_base(&mut self, id: &ItemId) {
        self.bases.retain(|(i, _, _)| i != id);
    }

    /// The D24 gate state.
    pub(crate) fn gate(&self) -> StdGuard<'_, GateState> {
        gate(&self.gate)
    }
}

/// Locks the gate state (a poisoned lock still holds consistent data: every mutation is a single
/// `Vec` operation).
pub(crate) fn gate(m: &StdMutex<GateState>) -> StdGuard<'_, GateState> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Wipes an abandoned unlock (review P78A-7): see [`VaultClient::op_unlock`].
struct AbandonGuard<'a> {
    inner: Arc<Mutex<Inner>>,
    lock_gen: &'a watch::Sender<u64>,
    ticket: u64,
    armed: bool,
}

impl Drop for AbandonGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // Cancels the unlock at its next await point (or before it starts) ...
        self.lock_gen.send_modify(|g| *g = g.wrapping_add(1));
        // ... and wipes what it already did, unless a newer unlock owns the state by then.
        let inner = self.inner.clone();
        let ticket = self.ticket;
        runtime::detach(async move {
            let mut g = inner.lock_owned().await;
            if g.unlock_ticket == Some(ticket) {
                g.forget_local();
                let _ =
                    tokio::time::timeout(std::time::Duration::from_secs(5), g.client.lock()).await;
                g.forget();
            }
        });
    }
}

/// An enrolled device's client. Create it from the persisted `DeviceState` with [`VaultClient::new`]
/// or get it from a [`crate::SetupSession`] flow.
#[derive(uniffi::Object)]
pub struct VaultClient {
    pub(crate) inner: Arc<Mutex<Inner>>,
    lock_gen: watch::Sender<u64>,
    /// `passkey_create` work still running (review P78D-3; `passkey_creates_settled`).
    pub(crate) creates: Arc<watch::Sender<usize>>,
    pub(crate) next_plan: AtomicU64,
    next_ticket: AtomicU64,
    pub(crate) gate: Arc<StdMutex<GateState>>,
    /// The app's store for the trusted key set (D95), if it set one.
    pub(crate) trusted_set: StdMutex<Option<Arc<dyn crate::keyless::TrustedSetStore>>>,
}

impl std::fmt::Debug for VaultClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultClient").finish_non_exhaustive()
    }
}

/// The account head a fresh device verified first (crypto §5.3, D105 (h)); see
/// [`VaultClient::first_verified_head`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AccountHeadInfo {
    /// Head seq.
    pub head_seq: u64,
    /// When it was written (ms, its writer's clock).
    pub head_created_at_ms: u64,
    /// The device that wrote it (base64url).
    pub writer_device_id: String,
    /// User-key epoch.
    pub user_key_epoch: u32,
}

/// The session and account as this client knows them. No secrets.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ClientStatus {
    /// The username.
    pub username: String,
    /// Account id (base64url).
    pub account_id: String,
    /// This device's id (base64url).
    pub device_id: String,
    /// This device's name.
    pub device_name: String,
    /// This device's key fingerprint (`"1a2b 3c4d 5e6f 7a8b"`).
    pub key_fingerprint: String,
    /// A server session exists.
    pub signed_in: bool,
    /// The vault keys are in RAM (a sync verified the account).
    pub unlocked: bool,
    /// The master password was entered in this unlock (a quick unlock has no `AuthKey`: account
    /// operations ask for the master password again).
    pub mp_entered: bool,
    /// `mp`, `unlock`, `recovery`.
    pub session_kind: Option<String>,
    /// When the session ends (ms): the master password is needed after that.
    pub session_expires_at_ms: Option<i64>,
    /// `active` or `needs_security_keys` (after a recovery: add two keys).
    pub account_state: Option<String>,
    /// The account's master-password age limit (s), after a sync.
    pub mp_max_age_s: Option<i64>,
    /// Registered security keys, after a sync.
    pub security_key_count: Option<u64>,
    /// A recovery is pending: show the banner with **Cancel recovery**.
    pub recovery: Option<RecoveryBannerInfo>,
    /// Last successful sync (ms).
    pub last_sync_ms: Option<u64>,
}

/// What a sync reported.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncSummary {
    /// The verified account head seq.
    pub account_seq: u64,
    /// Chain events (show `vault_fork_suspect` prominently).
    pub chain_events: Vec<ChainEventInfo>,
    /// Account events since the last sync.
    pub account_events: Vec<AccountEventInfo>,
    /// A pending or claimed recovery.
    pub recovery: Option<RecoveryBannerInfo>,
    /// `active` / `needs_security_keys`.
    pub account_state: String,
    /// The master password or its settings changed since this device last unlocked (crypto §2.3).
    pub kdf_changed: bool,
}

impl From<&SyncReport> for SyncSummary {
    fn from(r: &SyncReport) -> Self {
        Self {
            account_seq: r.account_seq,
            chain_events: r.chain_events.iter().map(Into::into).collect(),
            account_events: r.account_events.iter().map(Into::into).collect(),
            recovery: r.recovery.as_ref().map(Into::into),
            account_state: state_name(r.account_state),
            kdf_changed: r.kdf_changed,
        }
    }
}

fn state_name(s: pvault_core::client::AccountState) -> String {
    match s {
        pvault_core::client::AccountState::Active => "active",
        pvault_core::client::AccountState::NeedsSecurityKeys => "needs_security_keys",
    }
    .to_owned()
}

fn kind_name(k: SessionKind) -> String {
    match k {
        SessionKind::Mp => "mp",
        SessionKind::Unlock => "unlock",
        SessionKind::Web => "web",
        SessionKind::Recovery => "recovery",
    }
    .to_owned()
}

/// The result of an unlock.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UnlockOutcome {
    /// The sync that followed.
    pub sync: SyncSummary,
    /// The pre-login saw a new `KdfParams` record: "your master password or its settings changed on
    /// another device" (crypto §2.3).
    pub kdf_changed: bool,
}

/// The quick-unlock record after a master-password entry (crypto §8.3: "a new `LocalWrapKey` and
/// blob are made at every `MP` entry"), handed to the app's [`QuickUnlockSink`]: store `record` in
/// place of the old one, or delete the old one. An old record never stays after a master-password
/// entry.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum QuickUnlockSeal {
    /// A new record for this entry: store it, replacing the old one.
    Replace {
        /// The `stored` record (crypto §8.3), not a secret by itself.
        record: Vec<u8>,
        /// Until when it is valid (ms): this entry + the account's `mp_max_age_s`.
        not_after_ms: u64,
    },
    /// Delete the stored record: quick unlock is off until the next master-password entry seals a
    /// new one. `reason` is `None` when the app passed no wrapper (quick unlock is off), else the
    /// seal's error code (`key_invalidated`, `key_cancelled`, `key_failed`, …); the entry itself
    /// took effect either way.
    Delete {
        /// Why no record was sealed, when one was asked for.
        reason: Option<String>,
    },
}

/// Where a master-password entry puts its quick-unlock record (crypto §8.3), implemented by the
/// app (Keychain / app storage). Every master-password entry ([`VaultClient::unlock_with_password`],
/// [`VaultClient::enter_master_password`], [`VaultClient::change_master_password`]) takes one and
/// calls [`apply_seal`](Self::apply_seal) **exactly once as soon as the entry took effect** (the
/// server accepted the login or the change), before the call returns, **whether the call then
/// succeeds or fails** (a sync refused after the login: no route, `rollback` while
/// `restore_pending`, a network error; review P78E-3). So the app can't miss the seal on an error
/// path. A call that fails before the entry took effect (wrong master password, no network,
/// cancelled) doesn't call it: the stored record stays, as no master password was entered.
///
/// Called synchronously on a library worker thread while the call runs; keep it short (a storage
/// write). It can't fail: if storing `record` fails, delete the stored record instead.
#[uniffi::export(with_foreign)]
pub trait QuickUnlockSink: Send + Sync {
    /// Store or delete the quick-unlock record per `seal`.
    fn apply_seal(&self, seal: QuickUnlockSeal);
}

pub(crate) fn now_ms() -> u64 {
    wall_clock_ms()
}

/// Re-derives `KEK` from `mp` with the remembered `KdfParams` and compares it in constant time
/// with this unlock's (D24, risky actions). No server call.
async fn mp_matches(g: &Inner, mp: pvault_core::secret::SecretString) -> Result<bool> {
    let kek = g
        .kek
        .as_ref()
        .map(Kek::clone_secret)
        .ok_or_else(|| PvaultError::locked("locked", "the vault is locked"))?;
    let state = g.client.device_state();
    let remembered = state
        .remembered()?
        .ok_or_else(|| PvaultError::internal("no remembered KDF record"))?;
    let record = check_prelogin(
        &state.account_id,
        &remembered.params.to_bytes(),
        Some(&remembered),
    )?
    .params;
    let (_, k) = runtime::blocking(move || derive_auth_key_and_kek(&mp, &record)).await??;
    // `Kek`'s `PartialEq` is constant-time (pvault-core `secret_key_newtype!`).
    Ok(k == kek)
}

impl VaultClient {
    pub(crate) fn from_core(client: CoreClient) -> Arc<Self> {
        let persisted = Vec::new();
        let gate = Arc::new(StdMutex::new(GateState::new(
            client.device_state().device_id,
        )));
        Arc::new(Self {
            inner: Arc::new(Mutex::new(Inner {
                client,
                kek: None,
                mp_entered_ms: None,
                synced_ms: None,
                persisted,
                bases: VecDeque::new(),
                gate: gate.clone(),
                unlock_ticket: None,
                imports: HashMap::new(),
                pending_kit: None,
                pending_restore: None,
                passkey_pending: None,
                icon_limiter: pvault_core::icon::IconRateLimiter::new(),
            })),
            lock_gen: watch::Sender::new(0),
            creates: Arc::new(watch::Sender::new(0)),
            next_plan: AtomicU64::new(1),
            next_ticket: AtomicU64::new(1),
            gate,
            trusted_set: StdMutex::new(None),
        })
    }

    /// The app's trusted-set store, if set.
    pub(crate) fn trusted_set_store(&self) -> Option<Arc<dyn crate::keyless::TrustedSetStore>> {
        self.trusted_set
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// [`op`](Self::op) for a call that unlocks (review P78A-7): `f` gets a ticket and must set
    /// `unlock_ticket = Some(ticket)` before it creates any session state. If the caller drops this
    /// future before the result arrives, the guard cancels the task and wipes the client, unless
    /// another unlock has set its own ticket since. `lock()` during the call wins as with `op`.
    pub(crate) async fn op_unlock<R, F, Fut>(&self, f: F) -> Result<R>
    where
        F: FnOnce(OwnedMutexGuard<Inner>, u64) -> Fut + Send + 'static,
        Fut: Future<Output = Result<R>> + Send + 'static,
        R: Send + 'static,
    {
        let ticket = self.next_ticket.fetch_add(1, Ordering::Relaxed);
        let mut guard = AbandonGuard {
            inner: self.inner.clone(),
            lock_gen: &self.lock_gen,
            ticket,
            armed: true,
        };
        let r = self.op(move |g| f(g, ticket)).await;
        guard.armed = false;
        r
    }

    /// Runs `f` with the client on the crate runtime, cancelled by a [`lock`](Self::lock).
    pub(crate) async fn op<R, F, Fut>(&self, f: F) -> Result<R>
    where
        F: FnOnce(OwnedMutexGuard<Inner>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<R>> + Send + 'static,
        R: Send + 'static,
    {
        let inner = self.inner.clone();
        let mut rx = self.lock_gen.subscribe();
        runtime::run(async move {
            let guard = inner.lock_owned().await;
            tokio::select! {
                biased;
                _ = rx.changed() => Err(PvaultError::locked("locked", "the vault was locked")),
                r = f(guard) => r,
            }
        })
        .await
    }

    /// Seals a new quick-unlock record from this unlock's `KEK` and master-password entry
    /// (crypto §8.3): returns (`stored`, `not_after_ms`).
    pub(crate) fn seal_now(
        g: &Inner,
        boot: &[u8; pvault_core::device::BOOT_ID_LEN],
        wrapper: &dyn LocalKeyWrapper,
    ) -> Result<(Vec<u8>, u64)> {
        let need_mp = || {
            PvaultError::locked(
                "mp_entry_required",
                "quick unlock is set up right after a master-password unlock",
            )
        };
        let entered = g.mp_entered_ms.ok_or_else(need_mp)?;
        let kek = g.kek.as_ref().ok_or_else(need_mp)?;
        let max_age = g
            .client
            .mp_max_age_s()
            .and_then(|s| u64::try_from(s).ok())
            .map_or(DEFAULT_MP_MAX_AGE_MS, |s| s.saturating_mul(1000));
        let not_after = entered.saturating_add(max_age);
        if not_after <= now_ms() {
            return Err(need_mp());
        }
        let ctx = local_unlock::context(g.client.device_state())?;
        let stored = local_unlock::seal(kek, &ctx, boot, not_after, wrapper)?;
        Ok((stored, not_after))
    }

    /// The quick-unlock record after a master-password entry (crypto §8.3): a new one when the app
    /// gave its wrapper, else (or when sealing fails) "delete the old one". Never fails the entry.
    pub(crate) fn reseal_after_mp_entry(
        g: &Inner,
        boot: &[u8; pvault_core::device::BOOT_ID_LEN],
        wrapper: Option<&dyn LocalKeyWrapper>,
    ) -> QuickUnlockSeal {
        let Some(w) = wrapper else {
            return QuickUnlockSeal::Delete { reason: None };
        };
        match Self::seal_now(g, boot, w) {
            Ok((record, not_after_ms)) => QuickUnlockSeal::Replace {
                record,
                not_after_ms,
            },
            Err(e) => QuickUnlockSeal::Delete {
                reason: Some(e.code().to_owned()),
            },
        }
    }

    /// The tail of a master-password login the server accepted (crypto §8.3, review P78E-3): the
    /// session keys and the verified sync, then the new quick-unlock record (sealed after the sync,
    /// so its `not_after` uses the account's `mp_max_age_s`) handed to `sink` **whether the sync
    /// worked or not**: the entry took effect at the login.
    pub(crate) async fn sync_after_mp_login(
        g: &mut Inner,
        kek: Kek,
        boot: &[u8; pvault_core::device::BOOT_ID_LEN],
        wrapper: Option<&dyn LocalKeyWrapper>,
        sink: &dyn QuickUnlockSink,
    ) -> Result<SyncSummary> {
        let sync = Self::after_sign_in(g, kek, true).await;
        sink.apply_seal(Self::reseal_after_mp_entry(g, boot, wrapper));
        sync
    }

    /// After an unlock or a recovery/enrolment: sync and remember the session keys.
    pub(crate) async fn after_sign_in(
        g: &mut Inner,
        kek: Kek,
        mp_entered: bool,
    ) -> Result<SyncSummary> {
        g.kek = Some(kek);
        g.mp_entered_ms = mp_entered.then(now_ms);
        let r = g.client.sync().await?;
        g.synced_ms = Some(now_ms());
        Ok(SyncSummary::from(&r))
    }
}

#[uniffi::export]
impl VaultClient {
    /// A locked client for a persisted `device_state`. `key` must be this device's key (its public
    /// key must equal the one in the state: `device_key_mismatch` otherwise).
    #[uniffi::constructor]
    pub fn new(
        endpoint: Arc<Endpoint>,
        info: ClientInfo,
        device_state: Vec<u8>,
        key: Arc<dyn DeviceKey>,
    ) -> Result<Arc<Self>> {
        let config = info.config()?;
        let state = DeviceState::decode(&device_state).map_err(|e| {
            PvaultError::invalid(e.code(), "the device state can't be read by this version")
        })?;
        if state.platform != info.platform.core() {
            return Err(PvaultError::bad("the device state is for another platform"));
        }
        let signer = ForeignSigner::new(key)?;
        if state.sign_alg != SignAlg::P256.code()
            || pvault_core::client::DeviceSigner::public_key(&signer) != state.sign_pk
        {
            return Err(PvaultError::key(
                "device_key_mismatch",
                "the device key is not the one this device enrolled with",
            ));
        }
        let c = Self::from_core(Client::new(endpoint.transport(), signer, config, state));
        if let Ok(mut g) = c.inner.try_lock() {
            g.persisted = device_state;
        }
        Ok(c)
    }

    /// The persisted `DeviceState` (opaque bytes; non-secret except a key blob wrapped by `KEK`).
    pub async fn device_state(&self) -> Result<Vec<u8>> {
        self.op(|mut g| async move {
            let s = g.client.device_state().encode();
            g.persisted.clone_from(&s);
            Ok(s)
        })
        .await
    }

    /// The device state if it changed since it was last handed out (persist it then), else `None`.
    /// Call after every unlock, sync and write.
    pub async fn take_device_state_update(&self) -> Result<Option<Vec<u8>>> {
        self.op(|mut g| async move {
            let s = g.client.device_state().encode();
            if s == g.persisted {
                return Ok(None);
            }
            g.persisted.clone_from(&s);
            Ok(Some(s))
        })
        .await
    }

    /// The account head this device verified **first**, with no remembered chain state (a fresh
    /// enrolment, crypto §5.3, D105 (h)): show its time, writer device and key epoch on the
    /// enrolment's done screen; the user is the only check that the server didn't serve an old,
    /// validly signed state. `None` before the first sync and for a client made from a stored
    /// state that had verified a head before. Same fields as [`RecoveryClaimInfo`]'s head.
    ///
    /// [`RecoveryClaimInfo`]: crate::setup::RecoveryClaimInfo
    pub async fn first_verified_head(&self) -> Result<Option<AccountHeadInfo>> {
        self.op(|g| async move {
            Ok(g.client.first_verified_head().map(|h| AccountHeadInfo {
                head_seq: h.seq,
                head_created_at_ms: h.created_at_ms,
                writer_device_id: h.writer_device_id.to_b64url(),
                user_key_epoch: h.user_key_epoch,
            }))
        })
        .await
    }

    /// The status (no secrets).
    pub async fn status(&self) -> Result<ClientStatus> {
        self.op(|g| async move {
            let c = &g.client;
            let d = c.device_state();
            let s = c.session();
            Ok(ClientStatus {
                username: d.username.clone(),
                account_id: d.account_id.to_b64url(),
                device_id: d.device_id.to_b64url(),
                device_name: d.device_name.clone(),
                key_fingerprint: pvault_core::client::key_fingerprint_text(&d.sign_pk),
                signed_in: s.is_some(),
                unlocked: c.is_unlocked(),
                mp_entered: c.has_auth_key(),
                session_kind: s.map(|s| kind_name(s.kind)),
                session_expires_at_ms: s.map(|s| s.absolute_expires_at),
                account_state: c
                    .account_state()
                    .or(s.map(|s| s.account_state))
                    .map(state_name),
                mp_max_age_s: c.mp_max_age_s(),
                security_key_count: c.security_key_count(),
                recovery: c.recovery_banner().map(Into::into),
                last_sync_ms: g.synced_ms,
            })
        })
        .await
    }

    /// `GET /v1/meta` (works locked).
    pub async fn meta(&self) -> Result<ServerMeta> {
        self.op(|g| async move { Ok(g.client.meta().await?.into()) })
            .await
    }

    /// Unlock with the master password (api.md §4.3): pre-login with the crypto §2.3 checks,
    /// Argon2id (about a second, off the caller's thread), login with this boot's marker (for quick
    /// unlock later), then a verified sync, then (crypto §8.3, every master-password entry) a new
    /// quick-unlock record sealed with `wrapper` when quick unlock is on (`None` = off), handed to
    /// `sink` (replace or delete the stored record; also when the sync after the login fails, see
    /// [`QuickUnlockSink`]). Persist the device state afterwards.
    ///
    /// A wrong master password is `WrongCredentials` (`wrong_master_password`). If the sync fails
    /// (`rollback` while `meta().restore_pending`), the client stays signed in so the restore can be
    /// acknowledged; otherwise call [`lock`](Self::lock).
    pub async fn unlock_with_password(
        &self,
        master_password: String,
        boot_id: Vec<u8>,
        wrapper: Option<Arc<dyn LocalKeyWrapper>>,
        sink: Arc<dyn QuickUnlockSink>,
    ) -> Result<UnlockOutcome> {
        let mp = secret_string(master_password);
        let boot = self::boot_id(&boot_id)?;
        self.op_unlock(move |mut g, ticket| async move {
            g.forget();
            g.unlock_ticket = Some(ticket);
            let pre = g.client.prelogin().await?;
            let kdf_changed = pre.notice == KdfNotice::Changed;
            let params = pre.params.clone();
            let (auth_key, kek) =
                runtime::blocking(move || derive_auth_key_and_kek(&mp, &params)).await??;
            let session_kek = kek.clone_secret();
            let marker = boot_marker(&boot, &g.client.device_state().device_id);
            if let Err(e) = g
                .client
                .login_native(&pre.params, auth_key, kek, Some(marker))
                .await
            {
                return Err(if e.is_api("invalid_credentials") {
                    PvaultError::wrong(
                        "wrong_master_password",
                        if kdf_changed {
                            "wrong master password, or it was changed on another device"
                        } else {
                            "wrong master password"
                        },
                    )
                } else {
                    e.into()
                });
            }
            let sync = Self::sync_after_mp_login(
                &mut g,
                session_kek,
                &boot,
                wrapper.as_deref(),
                sink.as_ref(),
            )
            .await?;
            Ok(UnlockOutcome { sync, kdf_changed })
        })
        .await
    }

    /// Quick unlock (api.md §4.6, crypto §8.3) with the record from
    /// [`seal_local_unlock`](Self::seal_local_unlock): checks this boot and the expiry, has
    /// `wrapper` unwrap the `LocalWrapKey` (the app shows the biometric prompt first), opens `KEK`,
    /// signs in with the device key and syncs. On `QuickUnlock` errors and on a server
    /// `mp_required` (`reason`: `mp_age`, `restart`, `mp_changed`, …) delete the record and ask
    /// for the master password.
    pub async fn quick_unlock(
        &self,
        stored: Vec<u8>,
        boot_id: Vec<u8>,
        wrapper: Arc<dyn LocalKeyWrapper>,
    ) -> Result<UnlockOutcome> {
        let boot = self::boot_id(&boot_id)?;
        self.op_unlock(move |mut g, ticket| async move {
            g.forget();
            g.unlock_ticket = Some(ticket);
            let state = g.client.device_state().clone();
            let ctx = local_unlock::context(&state)?;
            let kek = local_unlock::open(&stored, &ctx, &boot, now_ms(), wrapper.as_ref())?;
            let session_kek = kek.clone_secret();
            g.client
                .quick_unlock(kek, boot_marker(&boot, &state.device_id))
                .await?;
            let sync = Self::after_sign_in(&mut g, session_kek, false).await?;
            Ok(UnlockOutcome {
                sync,
                kdf_changed: false,
            })
        })
        .await
    }

    /// Seals this unlock's `KEK` for quick unlock (crypto §8.3) **now**: for turning quick unlock
    /// on while unlocked with the master password entered (Settings). The master-password entries
    /// seal on their own (their `wrapper` and [`QuickUnlockSink`] arguments). `wrapper` wraps the fresh
    /// `LocalWrapKey`. Returns `stored`, the record to keep (Keychain / app storage; it opens only
    /// with the platform key), replacing any older one. Valid until the master-password entry + the
    /// account's `mp_max_age_s` (D22, 14 days by default). `mp_entry_required` after a quick unlock
    /// or a setup flow.
    pub async fn seal_local_unlock(
        &self,
        boot_id: Vec<u8>,
        wrapper: Arc<dyn LocalKeyWrapper>,
    ) -> Result<Vec<u8>> {
        let boot = self::boot_id(&boot_id)?;
        self.op(move |g| async move { Ok(Self::seal_now(&g, &boot, wrapper.as_ref())?.0) })
            .await
    }

    /// Checks a master password typed again against this unlock (before a risky action): Argon2id
    /// with the remembered record, no server call, constant-time compare. `true` = right. For a
    /// sensitive item use [`answer_sensitive_challenge_with_password`](Self::answer_sensitive_challenge_with_password)
    /// instead: a `true` here grants nothing.
    pub async fn verify_master_password(&self, master_password: String) -> Result<bool> {
        let mp = secret_string(master_password);
        self.op(move |g| async move { mp_matches(&g, mp).await })
            .await
    }

    /// Upgrades a quick-unlocked session to one holding the `AuthKey` (`status().mp_entered`), for
    /// the operations that answer `mp_entry_required` after a Face ID / fingerprint unlock: a full
    /// master-password login (pre-login checks, Argon2id, login with this boot's marker) and a
    /// verified sync, **without locking first**. A wrong master password (`wrong_master_password`)
    /// or a network failure before the login leaves the current unlock as it was. The old session
    /// is not ended on the server (its token expires within 5 minutes). This is a master-password
    /// entry (crypto §8.3): with `wrapper` (quick unlock on) a new record is sealed for it, with a
    /// later `not_after`, and handed to `sink` (replace or delete the old record), also when the
    /// sync after the login fails ([`QuickUnlockSink`]). If the caller goes away mid-call, the
    /// client is locked (as for any unlock, P78A-7).
    pub async fn enter_master_password(
        &self,
        master_password: String,
        boot_id: Vec<u8>,
        wrapper: Option<Arc<dyn LocalKeyWrapper>>,
        sink: Arc<dyn QuickUnlockSink>,
    ) -> Result<UnlockOutcome> {
        let mp = secret_string(master_password);
        let boot = self::boot_id(&boot_id)?;
        self.op_unlock(move |mut g, ticket| async move {
            if !g.client.is_unlocked() {
                return Err(PvaultError::locked(
                    "locked",
                    "unlock first (enter_master_password upgrades an unlocked session)",
                ));
            }
            g.unlock_ticket = Some(ticket);
            let pre = g.client.prelogin().await?;
            let kdf_changed = pre.notice == KdfNotice::Changed;
            let params = pre.params.clone();
            let (auth_key, kek) =
                runtime::blocking(move || derive_auth_key_and_kek(&mp, &params)).await??;
            let session_kek = kek.clone_secret();
            let marker = boot_marker(&boot, &g.client.device_state().device_id);
            // `login` changes the client only once the server accepted it.
            if let Err(e) = g
                .client
                .login_native(&pre.params, auth_key, kek, Some(marker))
                .await
            {
                return Err(if e.is_api("invalid_credentials") {
                    PvaultError::wrong("wrong_master_password", "wrong master password")
                } else {
                    e.into()
                });
            }
            g.forget_local();
            g.unlock_ticket = Some(ticket);
            let sync = Self::sync_after_mp_login(
                &mut g,
                session_kek,
                &boot,
                wrapper.as_deref(),
                sink.as_ref(),
            )
            .await?;
            Ok(UnlockOutcome { sync, kdf_changed })
        })
        .await
    }

    // --- D24 (crypto §10, TM-R37; module `sensitive`) -----------------------------------------------

    /// Registers this device's **sensitive-gate** public key (65 B SEC1 or SPKI DER): a P-256
    /// hardware key, separate from the device and unlock keys, that signs only after a biometric
    /// check per use (iOS Secure Enclave `.biometryCurrentSet`; Android Keystore
    /// `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`). Call it once after creating
    /// the client. Registering the same key again is a no-op; a different key is refused
    /// (`gate_key_mismatch`): make a new client after re-creating the key.
    pub fn set_sensitive_gate_key(&self, public_key: Vec<u8>) -> Result<()> {
        gate(&self.gate).set_key(&public_key)
    }

    /// A fresh single-use D24 challenge for `purpose` on `item_id`: the exact bytes the
    /// sensitive-gate key signs (ECDSA P-256 over SHA-256 of the message; iOS
    /// `.ecdsaSignatureMessageX962SHA256`, Android `SHA256withECDSA`). Valid for 2 minutes; a new
    /// one for the same item and purpose replaces it. `Passkey` is refused (`bad_request`): its
    /// proofs are bound to one ceremony, see [`passkey_challenge`](Self::passkey_challenge).
    pub fn sensitive_challenge(
        &self,
        item_id: String,
        purpose: SensitivePurpose,
    ) -> Result<Vec<u8>> {
        let id = crate::client_items::item_id_of(&item_id)?;
        gate(&self.gate).challenge(id, purpose)
    }

    /// Answers the pending challenge for (`item_id`, `purpose`) with the sensitive-gate key's
    /// signature (DER or 64 B P1363). Right: the next call of that purpose on that item (one call)
    /// is allowed within 30 s. The challenge is used up either way (`no_challenge`,
    /// `challenge_expired`, `gate_key_missing`, `bad_signature`).
    pub fn answer_sensitive_challenge(
        &self,
        item_id: String,
        purpose: SensitivePurpose,
        signature: Vec<u8>,
    ) -> Result<()> {
        let id = crate::client_items::item_id_of(&item_id)?;
        gate(&self.gate).answer_signature(id, purpose, &signature)
    }

    /// Answers the pending challenge with the master password instead (crypto §10: the fallback
    /// when biometrics are unavailable or cancelled): Argon2id with the remembered record (about a
    /// second, no server call), compared in constant time with this unlock's `KEK`. Wrong:
    /// `wrong_master_password`. The challenge is used up either way.
    pub async fn answer_sensitive_challenge_with_password(
        &self,
        item_id: String,
        purpose: SensitivePurpose,
        master_password: String,
    ) -> Result<()> {
        let id = crate::client_items::item_id_of(&item_id)?;
        let mp = secret_string(master_password);
        self.op(move |g| async move {
            let (_, context) = g.gate().take_pending(id, purpose)?;
            if !mp_matches(&g, mp).await? {
                return Err(PvaultError::wrong(
                    "wrong_master_password",
                    "wrong master password",
                ));
            }
            g.gate().grant(id, purpose, context);
            Ok(())
        })
        .await
    }

    /// Refreshes the session token when it is about to expire (api.md §4.8). Call it now and then
    /// while the app is unlocked and in the foreground; every flow also does it on its own.
    pub async fn keep_alive(&self) -> Result<()> {
        self.op(|mut g| async move { Ok(g.client.ensure_fresh().await?) })
            .await
    }

    /// Syncs and verifies (api.md §5.2). On a verification error (`rollback`, `fork`, …) lock and
    /// alert; a `rollback` while `meta().restore_pending` is the restore case
    /// ([`prepare_restore`](Self::prepare_restore)).
    pub async fn sync(&self) -> Result<SyncSummary> {
        self.op(|mut g| async move {
            let r = g.client.sync().await?;
            g.synced_ms = Some(now_ms());
            Ok(SyncSummary::from(&r))
        })
        .await
    }

    /// Locks (api.md §4.10): stops any running call, drops every key and decrypted record from RAM,
    /// then ends the session on the server (at most 5 s; the token dies within 5 minutes anyway).
    /// Never fails. The device state stays.
    pub async fn lock(&self) {
        self.lock_gen.send_modify(|g| *g = g.wrapping_add(1));
        let inner = self.inner.clone();
        let _ = runtime::run(async move {
            let mut g = inner.lock_owned().await;
            g.forget_local();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), g.client.lock()).await;
            g.forget();
            Ok(())
        })
        .await;
    }
}
