//! The unlocked vault: core's [`Client`] behind a lock, plus what the daemon keeps between requests
//! of one unlock (edit bases for the §5.5 merge, import plans, a regenerated kit). Everything is
//! dropped on lock; the client's keys and records are zeroizing types (TM-R19).
//!
//! The item API here is what IPC requests and other daemon modules (Secret Service, ssh-agent) use;
//! the field rules are in [`super::items`]. Reveal, copy and OTP of an item flagged `sensitive`
//! (D24, crypto §10, TM-R40) ask for the master password again first.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use pvault_core::client::{
    Client, EditBase, Error as ClientError, HeadFingerprints, ItemEdit, PendingKit, Transport,
};
use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::import::ImportPlan;
use pvault_core::kdf::{Kek, check_prelogin};
use pvault_core::model::{Overview, OverviewBody};
use pvault_core::secret::SecretString;
use pvault_native::ipc::{
    ErrorCode, Event, HeadFingerprintView, HeadFingerprintsView, HistoryEntryView, IpcError,
    ItemDraft, ItemFilter, ItemSummary, ItemView, PromptAnswer, PromptKind, VaultFingerprintView,
    VaultSummary,
};
use tokio::sync::{MutexGuard, broadcast};

use super::errors::{SESSION_GONE, bad, ce, internal, ipc, is_chain_error};
use super::items::{
    apply_draft, attachment_views, field_views, history_views, kind_name, matches, new_parts,
    otp_code, reveal_field, seed_refused, summary,
};
use super::seams::DaemonSigner;
use super::store::Store;
use crate::daemon::Prompter;

/// The daemon's core client.
pub type DaemonClient<T> = Client<T, DaemonSigner>;

/// How many edit bases (one per opened item revision) are kept for the merge.
const MAX_BASES: usize = 64;

/// Whether an edit may newly show a concealed field or weaken an ssh-agent policy (audit run 1,
/// C2; see [`Vault::update_item`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Loosen {
    /// The owner connection or the trusted panel: anything its user typed.
    Allow,
    /// Another connection, before an approval: such an edit isn't committed.
    Refuse,
    /// Another connection after the TM-R40 approval of exactly this exposure.
    Approved(super::items::Exposure),
}

/// What [`Vault::update_item`] did.
#[derive(Debug)]
pub enum Updated {
    /// Committed: the item id and its new revision.
    Saved {
        /// The item id.
        item: String,
        /// Its new revision.
        revision: u64,
    },
    /// Not committed: the edit would expose this ([`Loosen::Refuse`]).
    NeedsApproval(super::items::Exposure),
}

/// See the module docs.
pub struct Vault<T: Transport> {
    client: tokio::sync::Mutex<DaemonClient<T>>,
    store: Store,
    events: broadcast::Sender<Event>,
    restore_flag: Arc<AtomicBool>,
    alive: AtomicBool,
    /// Set by [`Vault::wipe`] at lock: nothing leaves the vault any more (P3A-3).
    dead: AtomicBool,
    /// This unlock's `KEK` (the client holds the same key): re-auth compares with it; quick-unlock
    /// sealing and the `MP` change need it from an `MP` entry (`mp_entered`).
    kek: Mutex<Option<Kek>>,
    mp_entered: AtomicBool,
    /// A master-password login while unlocked after a PIN unlock (orchestrator 2026-11-18): the
    /// server's MP clock and boot marker were refreshed, so a quick-unlock seal may count from it
    /// ([`Vault::seal_kek`]); the MP change still needs an MP unlock (the vault keeps the PIN
    /// unlock's server session, which can't step up to `mp_change`; review of 8a3d7cc).
    mp_login_entered: AtomicBool,
    /// Wall-clock ms of that `MP` entry (0 if this unlock wasn't one): quick unlock's `not_after`
    /// counts from it (D22: 14 days after the MP, not after turning quick unlock on).
    mp_entered_wall_ms: AtomicU64,
    bases: Mutex<VecDeque<(ItemId, u64, EditBase)>>,
    /// Audit run 1, C3: the title each item had before a connection that isn't the owner (or the
    /// paired browser extension) first renamed it, kept across locks in a sealed file
    /// (`renames.rs`) until the owner changes the title or acknowledges it. Approval prompts name
    /// that title ([`Vault::prompt_title`]): a requester could otherwise rename the item it wants
    /// to the title of one the owner releases readily.
    renamed: Mutex<super::renames::Notes>,
    /// `account_id ‖ device_id`: the HKDF info of the rename file's key.
    rename_info: Vec<u8>,
    pub(crate) imports: Mutex<HashMap<u64, (VaultId, ImportPlan)>>,
    /// Phase AP: `otpauth-migration://` import plans waiting for `MigrationApply` (RAM only, hold
    /// seeds; dropped on lock).
    pub(crate) migrations:
        Mutex<HashMap<u64, (VaultId, pvault_core::import::migration::MigrationPlan)>>,
    pub(crate) next_plan: AtomicU64,
    /// AP-D3 (data-model §21.2): passkeys used by an assertion whose `last_used_at` write is still
    /// to do. The assertion answers first; the write runs after it as a background step
    /// (`passkeys::record_uses`, final review M1). RAM only, dropped on lock.
    pub(crate) passkey_uses: Mutex<Vec<(VaultId, ItemId, Vec<u8>)>>,
    pub(crate) pending_kit: Mutex<Option<PendingKit>>,
    /// A user-key rotation's new kit, shown and waiting for its self-test (crypto §9).
    pub(crate) pending_rotation: Mutex<Option<pvault_core::client::PendingRotation>>,
    heads: Mutex<Option<HeadFingerprints>>,
    /// When the last verified sync finished (ms since the epoch).
    synced_ms: Mutex<Option<u64>>,
    /// The account's security-key credential ids, for D46 approvals (fetched once per unlock,
    /// dropped when keys change).
    key_ids: Mutex<Option<Vec<Vec<u8>>>>,
    /// Phase 6: HIBP results, the desktop's open target (RAM only, D3; cleared on lock).
    pub(crate) rot: super::health::RotRam,
    /// D119: the state of this computer's own copy.
    pub(crate) rescue: super::rescue_copy::RescueRam,
    /// Item icons: decoded pixels and app lookups (RAM only, dropped on lock; `super::icons`).
    pub(crate) icons: super::icons::IconRam,
}

fn rotation_of(ov: &Overview) -> Option<&pvault_core::model::RotationOverview> {
    match &ov.body {
        OverviewBody::Login(l) => l.rotation.as_ref(),
        _ => None,
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl<T: Transport> Drop for Vault<T> {
    fn drop(&mut self) {
        // The token dies within 5 minutes on the server; the keys go now.
        self.client.get_mut().forget_secrets();
        lock(&self.kek).take();
        lock(&self.bases).clear();
        lock(&self.imports).clear();
        lock(&self.migrations).clear();
        lock(&self.passkey_uses).clear();
        lock(&self.pending_kit).take();
        lock(&self.pending_rotation).take();
        self.rot.clear();
        self.icons.clear();
    }
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Where an item lives.
pub(crate) fn locate<T: Transport>(
    c: &DaemonClient<T>,
    item: &ItemId,
) -> Result<VaultId, IpcError> {
    let not_found = || IpcError::new(ErrorCode::NotFound, "no such item");
    let v = c
        .vault_ids()
        .into_iter()
        .find(|v| c.vault(v).is_ok_and(|vv| vv.records.contains_key(item)))
        .ok_or_else(not_found)?;
    // The daemon's own generation records (D63/D64) don't exist for any IPC client (review 6):
    // every item request (read, reveal, update, trash, restore, delete, attachments) goes through
    // here.
    if is_record(c, &v, item) {
        return Err(not_found());
    }
    Ok(v)
}

/// D73: a vault's Keyring role as IPC names it ([`VaultSummary::keyring_role`]).
pub(crate) fn keyring_role_name(
    r: pvault_core::client::KeyringRole,
    me: &pvault_core::encoding::DeviceId,
) -> String {
    use pvault_core::client::KeyringRole as R;
    match r {
        R::Device(d) if &d == me => "own".into(),
        R::Device(d) => format!("device:{}", hex::encode(d.as_bytes())),
        R::Shared => "shared".into(),
        R::Legacy => "legacy".into(),
        R::Other => "other".into(),
    }
}

/// Whether `item` in `v` is a daemon generation record ([`super::quick_anchor::is_daemon_record`]).
fn is_record<T: Transport>(c: &DaemonClient<T>, v: &VaultId, item: &ItemId) -> bool {
    c.overviews(v).is_ok_and(|ovs| {
        ovs.iter()
            .any(|(id, ov)| id == item && super::quick_anchor::is_daemon_record(c, v, ov))
    })
}

/// Refuses an item that would look like a daemon generation record (a secure note with a record
/// title in the Keyring vault): only the daemon writes those (review 6).
pub(crate) fn refuse_record_lookalike<T: Transport>(
    c: &DaemonClient<T>,
    v: &VaultId,
    ov: &Overview,
) -> Result<(), IpcError> {
    if super::quick_anchor::is_daemon_record(c, v, ov) {
        return Err(bad("that title is reserved for the daemon's own records"));
    }
    Ok(())
}

pub(crate) fn parse_item(s: &str) -> Result<ItemId, IpcError> {
    ItemId::from_b64url(s).map_err(|_| bad("bad item id"))
}

fn parse_vault(s: &str) -> Result<VaultId, IpcError> {
    VaultId::from_b64url(s).map_err(|_| bad("bad vault id"))
}

impl<T: Transport> Vault<T> {
    pub(crate) fn new(
        client: DaemonClient<T>,
        store: Store,
        events: broadcast::Sender<Event>,
        restore_flag: Arc<AtomicBool>,
        kek: Kek,
        mp_entered: bool,
    ) -> Self {
        let heads = client.head_fingerprints().ok();
        let st = client.device_state();
        let rename_info = [st.account_id.as_bytes().as_slice(), st.device_id.as_bytes()].concat();
        // C3: the rename records of earlier lock periods (items that are gone are dropped after
        // the next sync, when the client holds every vault).
        let notes = Self::load_renames(&store, &kek, &rename_info);
        // D94 (IP-9 H1/M3): this vault's copy of the store reads and writes the `KEK`-tagged files.
        let store = store.with_tag_key(super::local_tags::TagKey::derive_raw(
            kek.expose_secret(),
            st.account_id.as_bytes(),
            st.device_id.as_bytes(),
        ));
        Self {
            client: tokio::sync::Mutex::new(client),
            store,
            events,
            restore_flag,
            alive: AtomicBool::new(true),
            dead: AtomicBool::new(false),
            kek: Mutex::new(Some(kek)),
            mp_entered: AtomicBool::new(mp_entered),
            mp_login_entered: AtomicBool::new(false),
            mp_entered_wall_ms: AtomicU64::new(if mp_entered {
                super::wall_clock_ms()
            } else {
                0
            }),
            bases: Mutex::new(VecDeque::new()),
            renamed: Mutex::new(notes),
            rename_info,
            imports: Mutex::new(HashMap::new()),
            migrations: Mutex::new(HashMap::new()),
            next_plan: AtomicU64::new(1),
            passkey_uses: Mutex::new(Vec::new()),
            pending_kit: Mutex::new(None),
            pending_rotation: Mutex::new(None),
            heads: Mutex::new(heads),
            synced_ms: Mutex::new(None),
            key_ids: Mutex::new(None),
            rot: super::health::RotRam::default(),
            rescue: super::rescue_copy::RescueRam::default(),
            icons: super::icons::IconRam::default(),
        }
    }

    /// C3: drops the rename records of items the synced client no longer has (deleted, or their
    /// vault gone), saving the file if any went.
    fn prune_renames(&self, c: &DaemonClient<T>) {
        let gone = {
            let mut notes = lock(&self.renamed);
            let before = notes.len();
            notes.retain(|id, _| locate(c, id).is_ok());
            notes.len() != before
        };
        if gone {
            self.save_renames();
        }
    }

    /// The rename records in the data dir, opened under `kek` (empty if none, or if the file
    /// doesn't open: logged).
    fn load_renames(store: &Store, kek: &Kek, info: &[u8]) -> super::renames::Notes {
        let Ok(Some(bytes)) = store.load_data_file(super::renames::FILE) else {
            return super::renames::Notes::new();
        };
        let key = super::renames::FileKey::derive(kek.expose_secret(), info);
        super::renames::open(&key, &bytes).unwrap_or_else(|| {
            tracing::warn!("rename records didn't open (edited, damaged or another key); empty");
            super::renames::Notes::new()
        })
    }

    /// Seals the rename records under this unlock's `KEK` into the data dir (the file goes when
    /// there are none). Failures are logged: the records stay in RAM for this lock period.
    fn save_renames(&self) {
        let notes = lock(&self.renamed).clone();
        let r = if notes.is_empty() {
            self.store.remove_data_file(super::renames::FILE)
        } else {
            let Some(kek) = lock(&self.kek).as_ref().map(Kek::clone_secret) else {
                return;
            };
            let key = super::renames::FileKey::derive(kek.expose_secret(), &self.rename_info);
            match super::renames::seal(&key, &notes) {
                Some(b) => self.store.save_data_file(super::renames::FILE, &b),
                None => {
                    tracing::warn!("rename records couldn't be sealed");
                    return;
                }
            }
        };
        if let Err(e) = r {
            tracing::warn!(error = %e, "rename records couldn't be saved");
        }
    }

    /// C3: the item's rename record, for the desktop notice.
    pub(crate) fn rename_notice(
        &self,
        item: &str,
    ) -> Result<Option<pvault_native::ipc::RenameNoticeView>, IpcError> {
        let id = parse_item(item)?;
        Ok(lock(&self.renamed)
            .get(&id)
            .map(|n| pvault_native::ipc::RenameNoticeView {
                before: n.before.clone(),
                by: n.by.text().to_owned(),
            }))
    }

    /// C3: the owner keeps the current title; the record goes.
    pub(crate) fn acknowledge_rename(&self, item: &str) -> Result<(), IpcError> {
        let id = parse_item(item)?;
        let removed = lock(&self.renamed).remove(&id).is_some();
        if removed {
            self.save_renames();
        }
        Ok(())
    }

    /// The core client, for anything the item API here doesn't cover. Hold the guard briefly: every
    /// other request waits for it. Save the device state ([`Vault::save`]) after anything that
    /// signs in or syncs, and call [`Vault::changed`] after writes.
    ///
    /// After [`Vault::wipe`] the client has no keys: every call on it fails with "locked".
    pub async fn client(&self) -> MutexGuard<'_, DaemonClient<T>> {
        let mut c = self.client.lock().await;
        if self.is_dead() {
            c.forget_secrets();
        }
        c
    }

    /// The lock (TM-R19, P3A-3): marks the vault dead and wipes what it can now. The client's keys
    /// go at once unless a request holds the client; that request is cancelled by the daemon, and
    /// the next [`Vault::client`] wipes them. Every secret-releasing call checks the flag last.
    pub fn wipe(&self) {
        self.dead.store(true, Ordering::SeqCst);
        if let Ok(mut c) = self.client.try_lock() {
            c.forget_secrets();
        }
        lock(&self.kek).take();
        self.store.set_tag_key(None);
        lock(&self.bases).clear();
        lock(&self.imports).clear();
        lock(&self.migrations).clear();
        lock(&self.passkey_uses).clear();
        lock(&self.pending_kit).take();
        lock(&self.pending_rotation).take();
        lock(&self.key_ids).take();
        self.rot.clear();
        self.icons.clear();
    }

    /// Sends `event` to every client (Phase 6 rotation / health events; never a secret).
    pub(crate) fn emit(&self, event: Event) {
        let _ = self.events.send(event);
    }

    /// The device's local files.
    pub(crate) fn store(&self) -> &Store {
        &self.store
    }

    /// Whether [`Vault::wipe`] ran.
    pub fn is_dead(&self) -> bool {
        self.dead.load(Ordering::SeqCst)
    }

    /// `Err(Locked)` once wiped: checked right before a secret leaves the vault.
    pub(crate) fn ensure_live(&self) -> Result<(), IpcError> {
        if self.is_dead() {
            Err(IpcError::new(ErrorCode::Locked, "the vault locked"))
        } else {
            Ok(())
        }
    }

    /// Whether the server session still lives (false after `device_revoked` / `session_ended`).
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    /// Marks the server session gone (the daemon locks after the request).
    pub(crate) fn mark_ended(&self) {
        self.alive.store(false, Ordering::SeqCst);
    }

    /// D63: the key of the keyring-apps file, from this unlock's `KEK` (an `MP` entry or a quick
    /// unlock: both hold the same `KEK`) and the account and device ids. `None` once wiped.
    pub(crate) async fn keyring_keep_key(&self) -> Option<crate::keyring_keep::KeepKey> {
        let kek = lock(&self.kek).as_ref().map(Kek::clone_secret)?;
        let (account, device) = {
            let c = self.client.lock().await;
            let st = c.device_state();
            (st.account_id, st.device_id)
        };
        if self.is_dead() {
            return None;
        }
        Some(crate::keyring_keep::KeepKey::derive(
            kek.expose_secret(),
            account.as_bytes(),
            device.as_bytes(),
        ))
    }

    /// The "quick unlock is on" flag's MAC for this unlock's `KEK` (any unlock: an `MP` or a PIN
    /// one), see [`super::quick_flag_mac`].
    pub(crate) async fn quick_flag_mac(&self) -> Option<hmac::Hmac<sha2::Sha256>> {
        let kek = lock(&self.kek).as_ref().map(Kek::clone_secret)?;
        let (account, device) = {
            let c = self.client.lock().await;
            let st = c.device_state();
            (st.account_id, st.device_id)
        };
        if self.is_dead() {
            return None;
        }
        Some(super::quick_flag_mac(
            kek.expose_secret(),
            account.as_bytes(),
            device.as_bytes(),
        ))
    }

    /// D64's "survives restarts" setting MAC for this unlock's `KEK`, see
    /// [`super::quick_setting_mac`].
    pub(crate) async fn quick_setting_mac(&self, g: u64) -> Option<hmac::Hmac<sha2::Sha256>> {
        let kek = lock(&self.kek).as_ref().map(Kek::clone_secret)?;
        let (account, device) = {
            let c = self.client.lock().await;
            let st = c.device_state();
            (st.account_id, st.device_id)
        };
        if self.is_dead() {
            return None;
        }
        Some(super::quick_setting_mac(
            kek.expose_secret(),
            account.as_bytes(),
            device.as_bytes(),
            g,
        ))
    }

    /// The lock policy file's MAC over `body` for this unlock's `KEK` (any unlock), see
    /// [`super::lock_policy_mac`].
    pub(crate) async fn lock_policy_mac(&self, body: &str) -> Option<hmac::Hmac<sha2::Sha256>> {
        let kek = lock(&self.kek).as_ref().map(Kek::clone_secret)?;
        let (account, device) = {
            let c = self.client.lock().await;
            let st = c.device_state();
            (st.account_id, st.device_id)
        };
        if self.is_dead() {
            return None;
        }
        Some(super::lock_policy_mac(
            kek.expose_secret(),
            account.as_bytes(),
            device.as_bytes(),
            body,
        ))
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    async fn settings_mac(&self, label: &[u8], body: &str) -> Option<hmac::Hmac<sha2::Sha256>> {
        let kek = lock(&self.kek).as_ref().map(Kek::clone_secret)?;
        let (account, device) = {
            let c = self.client.lock().await;
            let st = c.device_state();
            (st.account_id, st.device_id)
        };
        if self.is_dead() {
            return None;
        }
        Some(super::settings_mac(
            kek.expose_secret(),
            label,
            account.as_bytes(),
            device.as_bytes(),
            body,
        ))
    }

    /// The `KEK` of this unlock's `MP` entry, if it was one.
    pub(crate) fn mp_kek(&self) -> Option<Kek> {
        if !self.mp_entered.load(Ordering::SeqCst) {
            return None;
        }
        lock(&self.kek).as_ref().map(Kek::clone_secret)
    }

    /// This unlock's `KEK` (any factor).
    pub(crate) fn current_kek(&self) -> Option<Kek> {
        lock(&self.kek).as_ref().map(Kek::clone_secret)
    }

    /// After an `MP` change: the new `KEK`, typed in this unlock.
    pub(crate) fn set_mp_kek(&self, kek: Kek) {
        // D94: the tagged files follow the new `KEK` (`rename_info` is account ‖ device).
        let (account, device) = self.rename_info.split_at(16);
        let key = super::local_tags::TagKey::derive_raw(kek.expose_secret(), account, device);
        self.rescue.hold(|| self.store.retag(key));
        *lock(&self.kek) = Some(kek);
        // C3: the rename file follows the new `KEK`.
        self.save_renames();
        self.mp_entered_wall_ms
            .store(super::wall_clock_ms(), Ordering::SeqCst);
        self.mp_entered.store(true, Ordering::SeqCst);
    }

    /// Wall-clock ms of this unlock's `MP` entry, or of the MP login while unlocked
    /// ([`Vault::mp_login_entry`]), if there was one.
    pub(crate) fn mp_entered_wall_ms(&self) -> Option<u64> {
        self.mp_entered()
            .then(|| self.mp_entered_wall_ms.load(Ordering::SeqCst))
    }

    /// The `KEK` a quick-unlock seal may use: from this unlock's `MP` entry or an MP login while
    /// unlocked (the server's MP clock and marker match either).
    pub(crate) fn seal_kek(&self) -> Option<Kek> {
        if !self.mp_entered() || self.is_dead() {
            return None;
        }
        lock(&self.kek).as_ref().map(Kek::clone_secret)
    }

    /// Records an MP login while unlocked (the server accepted it just now). Nothing on a dead
    /// vault.
    pub(crate) fn mp_login_entry(&self) {
        if self.is_dead() {
            return;
        }
        self.mp_entered_wall_ms
            .store(super::wall_clock_ms(), Ordering::SeqCst);
        self.mp_login_entered.store(true, Ordering::SeqCst);
    }

    /// The `KEK` of `mp` with the remembered record (no server call) compared in constant time with
    /// this unlock's.
    async fn mp_matches(&self, mp: SecretString) -> Result<bool, IpcError> {
        let kek = lock(&self.kek)
            .as_ref()
            .map(Kek::clone_secret)
            .ok_or_else(|| IpcError::new(ErrorCode::Locked, "the vault locked"))?;
        let state = self.client.lock().await.device_state().clone();
        let remembered = state
            .remembered()
            .map_err(ce)?
            .ok_or_else(|| internal("no remembered KDF record"))?;
        let record = check_prelogin(
            &state.account_id,
            &remembered.params.to_bytes(),
            Some(&remembered),
        )
        .map_err(|e| ce(e.into()))?
        .params;
        let (_, k) = super::derive(mp, record).await?;
        Ok(k == kek)
    }

    /// Checks a master password typed on another connection (it becomes the owner connection).
    pub(crate) async fn verify_mp(&self, mp: SecretString) -> Result<(), IpcError> {
        self.ensure_live()?;
        if self.mp_matches(mp).await? {
            self.ensure_live()
        } else {
            Err(IpcError::new(
                ErrorCode::WrongCredentials,
                "wrong master password",
            ))
        }
    }

    /// Asks `kind` (a master-password prompt) up to three times and checks the answer.
    async fn ask_mp(&self, prompts: &Prompter, kind: PromptKind) -> Result<(), IpcError> {
        self.ask_mp_typed(prompts, kind).await.map(drop)
    }

    /// [`Vault::ask_mp`], giving back the master password that matched (for a server login).
    async fn ask_mp_typed(
        &self,
        prompts: &Prompter,
        kind: PromptKind,
    ) -> Result<SecretString, IpcError> {
        for _ in 0..3 {
            let answer = prompts
                .ask(kind.clone(), std::time::Duration::from_secs(120))
                .await?;
            let PromptAnswer::Secret(mp) = answer else {
                return Err(IpcError::new(ErrorCode::Cancelled, "cancelled"));
            };
            let mp = mp.into_secret_string().ok_or_else(|| bad("not UTF-8"))?;
            if self.mp_matches(mp.clone_secret()).await? {
                self.ensure_live()?;
                return Ok(mp);
            }
        }
        Err(IpcError::new(
            ErrorCode::WrongCredentials,
            "wrong master password",
        ))
    }

    /// The re-auth of crypto §10 on Linux: the master password typed again, its `KEK` re-derived
    /// with the remembered record (no server call) and compared in constant time with this unlock's.
    /// Three tries.
    pub async fn reauthenticate(
        &self,
        prompts: &Prompter,
        item_title: &str,
    ) -> Result<(), IpcError> {
        self.ask_mp(
            prompts,
            PromptKind::Reauthenticate {
                item_title: item_title.to_owned(),
            },
        )
        .await
    }

    /// The master password typed again to confirm `purpose` (a change that weakens locking,
    /// P3B-2). Three tries.
    pub(crate) async fn confirm_mp(
        &self,
        prompts: &Prompter,
        purpose: &str,
    ) -> Result<(), IpcError> {
        self.confirm_mp_showing(prompts, purpose, Vec::new()).await
    }

    /// [`Vault::confirm_mp`] with the settings a loosening changes, from → to (design v3
    /// `L-Prompts2` 14).
    pub(crate) async fn confirm_mp_showing(
        &self,
        prompts: &Prompter,
        purpose: &str,
        changes: Vec<pvault_native::ipc::SettingChange>,
    ) -> Result<(), IpcError> {
        self.ask_mp(
            prompts,
            PromptKind::ConfirmMasterPassword {
                purpose: crate::daemon::purpose_for(purpose),
                changes,
                offer_quick_pin: false,
                quick_pin_survives_restart: false,
            },
        )
        .await
    }

    /// [`Vault::confirm_mp_showing`], giving back the master password that matched.
    pub(crate) async fn confirm_mp_typed(
        &self,
        prompts: &Prompter,
        purpose: &str,
        changes: Vec<pvault_native::ipc::SettingChange>,
    ) -> Result<SecretString, IpcError> {
        self.ask_mp_typed(
            prompts,
            PromptKind::ConfirmMasterPassword {
                purpose: crate::daemon::purpose_for(purpose),
                changes,
                offer_quick_pin: false,
                quick_pin_survives_restart: false,
            },
        )
        .await
    }

    /// [`Vault::confirm_mp_typed`] for a prompt that may also carry a quick-unlock PIN
    /// (`ConfirmMasterPassword` with `offer_quick_pin`): gives back the master password that
    /// matched and the PIN, if one was typed. Three tries.
    pub(crate) async fn confirm_mp_with_pin(
        &self,
        prompts: &Prompter,
        kind: PromptKind,
    ) -> Result<(SecretString, Option<SecretString>), IpcError> {
        for _ in 0..3 {
            let answer = prompts
                .ask(kind.clone(), std::time::Duration::from_secs(120))
                .await?;
            let (mp, pin) = match answer {
                PromptAnswer::Secret(mp) => (mp, None),
                PromptAnswer::Unlock {
                    method: pvault_native::ipc::PromptUnlockMethod::MasterPassword,
                    secret,
                    quick_unlock_pin,
                } => (secret, quick_unlock_pin),
                _ => return Err(IpcError::new(ErrorCode::Cancelled, "cancelled")),
            };
            let mp = mp.into_secret_string().ok_or_else(|| bad("not UTF-8"))?;
            let pin = match pin {
                Some(p) => Some(p.into_secret_string().ok_or_else(|| bad("not UTF-8"))?),
                None => None,
            };
            if self.mp_matches(mp.clone_secret()).await? {
                self.ensure_live()?;
                return Ok((mp, pin));
            }
        }
        Err(IpcError::new(
            ErrorCode::WrongCredentials,
            "wrong master password",
        ))
    }

    /// Whether this unlock was a master-password entry, or an MP login while unlocked followed
    /// ([`Vault::mp_login_entry`]).
    pub(crate) fn mp_entered(&self) -> bool {
        self.mp_entered.load(Ordering::SeqCst) || self.mp_login_entered.load(Ordering::SeqCst)
    }

    /// How an approval prompt names an item whose current title is `current` (audit run 1, C3):
    /// as it is, or, when a connection that isn't the owner (or the browser extension) renamed it,
    /// with a warning first and the title it had before that (`renamed by another app from “Bank”
    /// to “Music”`; a prompt that shortens long names keeps the warning). Cleaned of control, bidi and
    /// format characters; a title is cut at 80 characters (40 each in the warning).
    pub(crate) fn prompt_title(&self, id: &ItemId, current: &str) -> String {
        let clean = |t: &str, max: usize| {
            let c = pvault_native::ipc::text::clean(t);
            if c.chars().count() > max {
                c.chars().take(max).chain(['…']).collect()
            } else {
                c
            }
        };
        match lock(&self.renamed).get(id) {
            Some(n) if n.before != current => format!(
                "renamed by {} from \u{201c}{}\u{201d} to \u{201c}{}\u{201d}",
                n.by.text(),
                clean(&n.before, 40),
                clean(current, 40)
            ),
            _ => clean(current, 80),
        }
    }

    /// An item's title for prompts ([`Vault::prompt_title`]), if the item exists.
    pub(crate) async fn item_title(&self, item: &str) -> Option<String> {
        let id = parse_item(item).ok()?;
        let c = self.client.lock().await;
        let v = locate(&c, &id).ok()?;
        c.overviews(&v)
            .ok()?
            .into_iter()
            .find(|(i, _)| *i == id)
            .map(|(_, o)| self.prompt_title(&id, &o.common.title))
    }

    /// D24 (P3A-5): an update that clears `sensitive` on a sensitive item needs the re-auth first.
    pub(crate) async fn gate_update(
        &self,
        item: &str,
        draft: &ItemDraft,
        prompts: &Prompter,
    ) -> Result<(), IpcError> {
        let id = parse_item(item)?;
        if draft.sensitive != Some(false) && !self.writes_secret(&id, draft).await? {
            return Ok(());
        }
        self.gate(&id, prompts).await
    }

    /// D24 (crypto §10, Phase 6 report): whether `draft` writes a concealed value of a stored
    /// **sensitive** item: a field that isn't kept and isn't one the item shows (its password, a
    /// details value, any custom field, a new field), or the notes. An ordinary password change of a
    /// sensitive login needs the re-auth like a reveal; an edit of what the list shows (title,
    /// username, URLs, tags) doesn't.
    async fn writes_secret(&self, id: &ItemId, draft: &ItemDraft) -> Result<bool, IpcError> {
        let c = self.client.lock().await;
        let v = locate(&c, id)?;
        let (ov, det) = c.item(&v, id).map_err(ce)?;
        if !ov.common.sensitive {
            return Ok(false);
        }
        let (shown, concealed): (Vec<_>, Vec<_>) = field_views(&ov, &det)
            .into_iter()
            .partition(|f| !f.concealed);
        let shown: std::collections::HashSet<String> = shown.into_iter().map(|f| f.id).collect();
        let field = draft
            .fields
            .iter()
            .any(|f| !f.keep && !f.id.as_ref().is_some_and(|i| shown.contains(i)));
        // A draft deletes every field it leaves out (review): leaving out a stored concealed one
        // (the password, the OTP, a custom field, a card's CVV …) is a write too. A built-in field
        // may come by its kind without an id.
        // The notes are written through `notes` / `keep_notes`, never as a field (below).
        let deletes = concealed
            .iter()
            .filter(|c| c.id != pvault_native::ipc::kinds::NOTES)
            .any(|c| {
                !draft.fields.iter().any(|f| match &f.id {
                    Some(i) => *i == c.id,
                    None => f.kind == c.id,
                })
            });
        // Notes: written when new ones come, or stored ones would be cleared (an editor with no
        // notes to keep sends `keep_notes: false` and none).
        let notes = !draft.keep_notes && (draft.notes.is_some() || det.common.notes.is_some());
        Ok(field || deletes || notes)
    }

    // SPEC-DEVIATION: crypto §10 wants the gate "implemented once in pvault-core and the daemon";
    // core has no re-auth gate yet, so it lives here (row in crypto.md §20).
    /// Re-auth if the item is sensitive (D24). Takes the client lock itself: call it before
    /// [`Vault::client`].
    pub(crate) async fn gate(&self, id: &ItemId, prompts: &Prompter) -> Result<(), IpcError> {
        let (sensitive, title) = {
            let c = self.client.lock().await;
            let v = locate(&c, id)?;
            let ov = c
                .overviews(&v)
                .map_err(ce)?
                .into_iter()
                .find(|(i, _)| i == id)
                .map(|(_, o)| o)
                .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no such item"))?;
            (ov.common.sensitive, ov.common.title)
        };
        // C3: named as before another connection's rename this lock period.
        let title = self.prompt_title(id, &title);
        if sensitive {
            if crate::daemon::requester().is_some() {
                // D65: a paired request's D24 prompt names who asks (the purpose text).
                self.confirm_mp(prompts, &format!("use the sensitive item \"{title}\""))
                    .await?;
            } else {
                self.reauthenticate(prompts, &title).await?;
            }
        }
        Ok(())
    }

    /// The account's security-key credential ids (cached for this unlock).
    pub(crate) async fn credential_ids(&self) -> Result<Vec<Vec<u8>>, IpcError> {
        if let Some(ids) = lock(&self.key_ids).clone() {
            return Ok(ids);
        }
        let c = self.client.lock().await;
        let keys = c.security_keys().await.map_err(ce)?;
        let ids: Vec<Vec<u8>> = keys.into_iter().map(|k| k.credential_id).collect();
        *lock(&self.key_ids) = Some(ids.clone());
        Ok(ids)
    }

    /// Forgets the cached credential ids (a key was added, removed or renamed).
    pub(crate) fn forget_key_list(&self) {
        lock(&self.key_ids).take();
    }

    /// Saves the device state.
    pub fn save(&self, c: &DaemonClient<T>) -> Result<(), IpcError> {
        self.store
            .save_device(c.device_state())
            .map_err(|e| internal(e.to_string()))
    }

    /// The heads as the client has them; while a request holds it, those last announced.
    pub(crate) fn heads(&self) -> Option<HeadFingerprints> {
        // Not every account write announces its heads ([`Self::changed`]).
        self.try_client()
            .and_then(|c| c.head_fingerprints().ok())
            .or_else(|| lock(&self.heads).clone())
    }

    /// Announces [`Event::ItemsChanged`] if the heads moved since the last call.
    pub fn changed(&self, c: &DaemonClient<T>) {
        let now = c.head_fingerprints().ok();
        let mut last = lock(&self.heads);
        if *last != now {
            *last = now;
            let _ = self.events.send(Event::ItemsChanged);
        }
    }

    /// Looks at a client error: a gone session marks the vault dead; a chain that doesn't verify is a
    /// restore (server says `restore_pending`) or a suspected fork. Returns the IPC error.
    pub(crate) async fn note_error(&self, c: &DaemonClient<T>, e: &ClientError) -> IpcError {
        if SESSION_GONE.iter().any(|code| e.is_api(code)) {
            self.alive.store(false, Ordering::SeqCst);
        } else if is_chain_error(e) {
            let restored = c
                .meta()
                .await
                .ok()
                .is_some_and(|m| m.restore_pending.is_some());
            if restored {
                self.restore_flag.store(true, Ordering::SeqCst);
                let _ = self.events.send(Event::RestorePending);
            } else {
                tracing::warn!(
                    code = e.code(),
                    "account chain does not verify: fork suspected"
                );
                let _ = self.events.send(Event::ForkSuspected);
            }
        }
        ipc(e)
    }

    /// Sync now (api.md §5.2), save, announce changes.
    pub async fn sync(&self) -> Result<(), IpcError> {
        let mut c = self.client.lock().await;
        match c.sync().await {
            Ok(r) => {
                if r.torn_retries > 0 {
                    // A vault key rotation landed between the reads (crypto §9); counts only.
                    tracing::info!(
                        retries = r.torn_retries,
                        "sync read again after a key rotation"
                    );
                }
                *lock(&self.synced_ms) = Some(now_ms());
                // The signed account policy (install-policy §5): accepted tightenings become the
                // remembered record; an unproven loosening or a broken chain keeps the remembered
                // values. Evidence: the `policy` action the record names (keyless, IP-4 Q3) or its
                // evidence event, checked against the signed key list (D88).
                let evidence = Box::pin(policy_evidence(&mut c, &self.store)).await;
                // IP-9 weakness 3 (D97): key removals are proven per key.
                let removals = Box::pin(c.key_removal_proofs(&self.store)).await;
                match c.vet_account_policy_proofs(evidence.as_ref(), &removals) {
                    Ok(Some(u)) if u.alert => tracing::warn!(
                        fields = ?u.rejected,
                        chain = ?u.chain_error.as_ref().map(|e| e.code()),
                        "account policy: a change was not applied (unproven loosening or chain error)"
                    ),
                    Ok(_) => {}
                    Err(e) => tracing::info!(code = e.code(), "account policy not vetted"),
                }
                self.save(&c)?;
                self.changed(&c);
                self.prune_renames(&c);
                Ok(())
            }
            Err(e) => Err(self.note_error(&c, &e).await),
        }
    }

    /// The client if no request holds it now (the live policy on the timer tick, IP-4).
    pub(crate) fn try_client(&self) -> Option<tokio::sync::MutexGuard<'_, DaemonClient<T>>> {
        self.client.try_lock().ok()
    }

    /// The vaults.
    pub async fn list_vaults(&self) -> Result<Vec<VaultSummary>, IpcError> {
        let c = self.client.lock().await;
        let mut out = Vec::new();
        let me = c.device_state().device_id;
        for v in c.vault_ids() {
            let ovs = c.overviews(&v).map_err(ce)?;
            let role = c.keyring_role(&v).map_err(ce)?;
            let name = ovs
                .iter()
                .find(|(_, o)| matches!(o.body, OverviewBody::VaultSettings(_)))
                .map(|(_, o)| o.common.title.clone())
                .unwrap_or_default();
            let items = ovs
                .iter()
                .filter(|(_, o)| kind_name(&o.body).is_some() && o.common.trashed_at.is_none())
                .count();
            out.push(VaultSummary {
                id: v.to_b64url(),
                name,
                items: u32::try_from(items).unwrap_or(u32::MAX),
                keyring: role.is_some(),
                keyring_role: role.map(|r| keyring_role_name(r, &me)),
                trash_retention_days: c.trash_retention_days(&v).map_err(ce)?,
            });
        }
        Ok(out)
    }

    /// The items matching `filter` (no secrets), sorted by title.
    pub async fn list_items(&self, filter: &ItemFilter) -> Result<Vec<ItemSummary>, IpcError> {
        let c = self.client.lock().await;
        let mut out = Vec::new();
        for v in c.vault_ids() {
            let view = c.vault(&v).map_err(ce)?;
            for (id, ov) in c.overviews(&v).map_err(ce)? {
                // The daemon's own records stay out of every client's list (review 6).
                if super::quick_anchor::is_daemon_record(&c, &v, &ov) {
                    continue;
                }
                let rev = view.records.get(&id).map_or(0, |r| r.revision);
                if let Some(s) = summary(v, id, rev, &ov).filter(|s| matches(s, filter)) {
                    out.push(s);
                }
            }
        }
        out.sort_by_key(|a| a.title.to_lowercase());
        Ok(out)
    }

    /// One item, concealed values left out. Keeps its edit base for a later update.
    pub async fn get_item(&self, item: &str) -> Result<ItemView, IpcError> {
        let id = parse_item(item)?;
        let c = self.client.lock().await;
        let v = locate(&c, &id)?;
        let (ov, det) = c.item(&v, &id).map_err(ce)?;
        let rev = c
            .vault(&v)
            .map_err(ce)?
            .records
            .get(&id)
            .map_or(0, |r| r.revision);
        let s = summary(v, id, rev, &ov)
            .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no such item"))?;
        if let Ok(base) = c.edit_base(&v, &id) {
            let mut bases = lock(&self.bases);
            if !bases.iter().any(|(i, r, _)| *i == id && *r == rev) {
                bases.push_back((id, rev, base));
                if bases.len() > MAX_BASES {
                    bases.pop_front();
                }
            }
        }
        Ok(ItemView {
            summary: s,
            fields: field_views(&ov, &det),
            attachments: attachment_views(&det),
            field_corrections: super::items::correction_views(&ov),
        })
    }

    /// A field's value (the user asked: reveal, copy, fill). A sensitive item asks for the master
    /// password first (through `prompts`, to the requesting connection or the desktop UI).
    pub async fn reveal(
        &self,
        item: &str,
        field: &str,
        prompts: &Prompter,
    ) -> Result<SecretString, IpcError> {
        let id = parse_item(item)?;
        // Codes, never seeds (D112): refused before the D24 prompt, which would be for nothing.
        if field == pvault_native::ipc::kinds::OTP {
            return Err(seed_refused());
        }
        if field != "username" {
            self.gate(&id, prompts).await?;
        }
        let c = self.client().await;
        let v = locate(&c, &id)?;
        let (ov, det) = c.item(&v, &id).map_err(ce)?;
        let value = reveal_field(&ov, &det, field)?;
        self.ensure_live()?;
        Ok(value)
    }

    /// The current TOTP code of a login: `(code, period, seconds left)`. Gated like [`Vault::reveal`].
    pub async fn otp(
        &self,
        item: &str,
        prompts: &Prompter,
    ) -> Result<(SecretString, u32, u32), IpcError> {
        let id = parse_item(item)?;
        self.gate(&id, prompts).await?;
        let c = self.client().await;
        let v = locate(&c, &id)?;
        let (_, det) = c.item(&v, &id).map_err(ce)?;
        let code = otp_code(&det, now_ms() / 1000)?;
        self.ensure_live()?;
        Ok(code)
    }

    /// Creates an item. Returns its id and revision.
    pub async fn create_item(
        &self,
        vault: &str,
        draft: ItemDraft,
    ) -> Result<(String, u64), IpcError> {
        let vault_id = parse_vault(vault)?;
        let now = now_ms();
        let (mut ov, mut det) = new_parts(&draft.kind, now)?;
        apply_draft(&mut ov, &mut det, draft, now)?;
        refuse_record_lookalike(&*self.client.lock().await, &vault_id, &ov)?;
        let edit = ItemEdit::new_item(vault_id, &ov, &det).map_err(ce)?;
        let id = edit.item_id;
        self.commit(vault_id, id, vec![edit]).await
    }

    /// Updates an item edited from `base_revision` (the §5.5 merge runs in core if the item moved).
    ///
    /// `loosen` (audit run 1, C2): whether the edit may newly show a concealed value or weaken an
    /// ssh-agent policy (an [`super::Exposure`], compared on the base the draft really applies
    /// to). [`Loosen::Refuse`] (a non-owner connection) returns
    /// [`Updated::NeedsApproval`] with what it would expose and leaves everything as it was (the
    /// base stays available for the retry); [`Loosen::Approved`] commits only if the edit exposes
    /// exactly what was approved, so a retry can't widen the approval.
    pub async fn update_item(
        &self,
        item: &str,
        base_revision: u64,
        draft: ItemDraft,
        loosen: Loosen,
    ) -> Result<Updated, IpcError> {
        let id = parse_item(item)?;
        let now = now_ms();
        let queue_changed;
        let edit = {
            let c = self.client.lock().await;
            let v = locate(&c, &id)?;
            let current = c.edit_base(&v, &id).map_err(ce)?;
            let (base, from_bases) = if current.revision() == base_revision {
                (current, false)
            } else {
                let mut bases = lock(&self.bases);
                let pos = bases
                    .iter()
                    .position(|(i, r, _)| *i == id && *r == base_revision)
                    .ok_or_else(|| {
                        IpcError::new(
                            ErrorCode::Conflict,
                            "the item changed since it was opened; open it again",
                        )
                    })?;
                let base = bases
                    .remove(pos)
                    .map(|(_, _, b)| b)
                    .ok_or_else(|| internal("base"))?;
                (base, true)
            };
            let (old_ov, old_det) = base.parts().map_err(ce)?;
            let (mut ov, mut det) = base.parts().map_err(ce)?;
            apply_draft(&mut ov, &mut det, draft, now)?;
            let e = super::items::exposure_change(&old_ov, &old_det, &ov, &det);
            let refusal = match loosen {
                // Review of the C3 fix: a non-owner edit from an older base would be merged by
                // core (§5.5), and a title conflict commits a copy under a new item id that the
                // rename record doesn't cover. Such an edit starts again from the current item.
                Loosen::Refuse | Loosen::Approved(_) if from_bases => Some(Err(IpcError::new(
                    ErrorCode::Conflict,
                    "the item changed since it was opened; open it again",
                ))),
                Loosen::Allow => None,
                _ if e.is_empty() => None,
                Loosen::Approved(a) if a == e => None,
                Loosen::Approved(_) => Some(Err(IpcError::new(
                    ErrorCode::Unauthorized,
                    "the edit changed after it was approved; try again",
                ))),
                Loosen::Refuse => Some(Ok(Updated::NeedsApproval(e))),
            };
            if let Some(r) = refusal {
                if from_bases {
                    lock(&self.bases).push_back((id, base_revision, base));
                }
                return r;
            }
            refuse_record_lookalike(&c, &v, &ov)?;
            let titles = (old_ov.common.title.clone(), ov.common.title.clone());
            queue_changed = rotation_of(&old_ov) != rotation_of(&ov);
            (v, ItemEdit::update(base, &ov, &det).map_err(ce)?, titles)
        };
        let (item, revision) = self.commit(edit.0, id, vec![edit.1]).await?;
        // D123: a new password took the login off the "to change" list.
        if queue_changed {
            self.emit(Event::RotationChanged {
                vault_id: edit.0.to_b64url(),
            });
        }
        // C3: remember the title before the first rename by another connection or by the paired
        // browser extension (a D65 request: not owner-equivalent here); the owner changing the
        // title clears it. Kept across locks (sealed file).
        let (before, after) = edit.2;
        if before != after {
            let by = if crate::daemon::requester().is_some() {
                Some(super::renames::By::BrowserExtension)
            } else if loosen == Loosen::Allow {
                None
            } else {
                Some(super::renames::By::AnotherApp)
            };
            let mut renamed = lock(&self.renamed);
            let changed = match by {
                None => renamed.remove(&id).is_some(),
                Some(by) => {
                    let new = !renamed.contains_key(&id);
                    renamed
                        .entry(id)
                        .or_insert(super::renames::Note { before, by });
                    new
                }
            };
            drop(renamed);
            if changed {
                self.save_renames();
            }
        }
        Ok(Updated::Saved { item, revision })
    }

    pub(crate) async fn commit(
        &self,
        vault: VaultId,
        id: ItemId,
        edits: Vec<ItemEdit>,
    ) -> Result<(String, u64), IpcError> {
        let mut c = self.client.lock().await;
        let r = c.commit(vault, edits, vec![]).await;
        if let Err(e) = r {
            return Err(self.note_error(&c, &e).await);
        }
        self.save(&c)?;
        self.changed(&c);
        let rev = c
            .vault(&vault)
            .map_err(ce)?
            .records
            .get(&id)
            .map_or(0, |r| r.revision);
        Ok((id.to_b64url(), rev))
    }

    /// Deletes a trashed item for good (a purge, api.md §5.4; the server drops its attachments).
    pub async fn delete_item(&self, item: &str) -> Result<(), IpcError> {
        let id = parse_item(item)?;
        let mut c = self.client.lock().await;
        let v = locate(&c, &id)?;
        let (ov, _) = c.item(&v, &id).map_err(ce)?;
        if ov.common.trashed_at.is_none() {
            return Err(bad("only an item in the trash can be deleted"));
        }
        if let Err(e) = c.purge(v, vec![id]).await {
            return Err(self.note_error(&c, &e).await);
        }
        self.save(&c)?;
        self.changed(&c);
        drop(c);
        if lock(&self.renamed).remove(&id).is_some() {
            self.save_renames();
        }
        Ok(())
    }

    /// A login's password history without the passwords (reveal one with
    /// [`Vault::reveal`] and the field `history:<index>`).
    pub async fn password_history(&self, item: &str) -> Result<Vec<HistoryEntryView>, IpcError> {
        let id = parse_item(item)?;
        let c = self.client.lock().await;
        let v = locate(&c, &id)?;
        let (_, det) = c.item(&v, &id).map_err(ce)?;
        history_views(&det)
    }

    /// The account head and every vault head of the last verified sync (crypto OPEN-6).
    pub async fn head_fingerprints(&self) -> Result<HeadFingerprintsView, IpcError> {
        let names: HashMap<String, String> = self
            .list_vaults()
            .await?
            .into_iter()
            .map(|v| (v.id, v.name))
            .collect();
        let c = self.client.lock().await;
        let f = c.head_fingerprints().map_err(ce)?;
        let view = |h: &pvault_core::client::HeadFingerprint| HeadFingerprintView {
            seq: h.seq,
            fingerprint: h.fingerprint.clone(),
        };
        Ok(HeadFingerprintsView {
            account: view(&f.account),
            vaults: f
                .vaults
                .iter()
                .map(|(id, h)| {
                    let vault = id.to_b64url();
                    VaultFingerprintView {
                        name: names.get(&vault).cloned().unwrap_or_default(),
                        vault,
                        head: view(h),
                    }
                })
                .collect(),
            synced_ms: lock(&self.synced_ms).map(super::items::ms),
        })
    }

    /// Moves an item to the trash, or back.
    pub async fn trash_item(&self, item: &str, trashed: bool) -> Result<(), IpcError> {
        let id = parse_item(item)?;
        let mut c = self.client.lock().await;
        let v = locate(&c, &id)?;
        let r = if trashed {
            c.trash(v, id).await
        } else {
            c.untrash(v, id).await
        };
        if let Err(e) = r {
            return Err(self.note_error(&c, &e).await);
        }
        self.save(&c)?;
        self.changed(&c);
        Ok(())
    }

    /// Takes an item out of the archive; a closed account's item is refused (rotation-agent §2.3).
    pub async fn unarchive_item(&self, item: &str) -> Result<(), IpcError> {
        let id = parse_item(item)?;
        let mut c = self.client.lock().await;
        let v = locate(&c, &id)?;
        if let Err(e) = c.unarchive(v, id).await {
            return Err(match super::rotation::rotation_error(&e) {
                Some(refused) => refused,
                None => self.note_error(&c, &e).await,
            });
        }
        self.save(&c)?;
        self.changed(&c);
        Ok(())
    }
}

/// What a paired `set_item_icon` did ([`Vault::set_item_icon_from_page`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IconSet {
    /// The icon was written.
    Written,
    /// Nothing to write: the stored icon is current (younger than 30 days, 64 px).
    Fresh,
    /// Nothing to write: the normalised favicon equals the stored icon.
    Same,
}

impl IconSet {
    /// The reason code logged for a write that didn't happen (never a host or URL).
    pub(crate) fn skip_code(&self) -> Option<&'static str> {
        match self {
            Self::Written => None,
            Self::Fresh => Some("icon_fresh"),
            Self::Same => Some("icon_same"),
        }
    }
}

#[cfg(test)]
mod icon_set_tests {
    use super::IconSet;

    /// The daemon's log for a `set_item_icon` that wrote nothing names why (icons-capture-fix).
    #[test]
    fn skip_codes() {
        assert_eq!(IconSet::Written.skip_code(), None);
        assert_eq!(IconSet::Fresh.skip_code(), Some("icon_fresh"));
        assert_eq!(IconSet::Same.skip_code(), Some("icon_same"));
    }
}

/// Why a page's icon wasn't set ([`Vault::set_item_icon_from_page`]): a stable code (an
/// `icon_*` code of the core, `unknown_item`, `locked`, `read_only_item`), or a request-layer error
/// (network, server, conflict). Never a host or URL.
#[derive(Debug)]
pub(crate) enum IconFail {
    /// A refusal code.
    Code(&'static str),
    /// A failed commit.
    Ipc(IpcError),
}

impl<T: Transport> Vault<T> {
    /// The pixels of the icons of `refs` ([`pvault_native::ipc::Request::ItemIcons`]): a login's
    /// stored icon, else, with `apps` (Linux), a keyring item's local app icon. Items without one,
    /// unknown ones, ones not in the named vault and the daemon's own records are left out.
    /// Decoded pixels are kept in [`super::icons::IconRam`].
    pub(crate) async fn item_icons(
        &self,
        refs: &[pvault_native::ipc::ItemRef],
        apps: bool,
    ) -> Result<Vec<pvault_native::ipc::ItemIconView>, IpcError> {
        use pvault_core::icon::{decode_stored, icon_hash};
        use pvault_native::ipc::{ItemIconView, MAX_ICON_BATCH};
        if refs.len() > MAX_ICON_BATCH {
            return Err(bad(format!("at most {MAX_ICON_BATCH} items per request")));
        }
        // Each icon at its own size (a stored one 64×64 or legacy 32×32, an app icon at most
        // `APP_ICON_PX`); anything over the wire limit is left out.
        let view =
            |r: &pvault_native::ipc::ItemRef, key: String, px: &pvault_core::icon::IconPixels| {
                ItemIconView::new(
                    r.vault.clone(),
                    r.id.clone(),
                    key,
                    px.width(),
                    px.height(),
                    px.rgba().to_vec(),
                )
            };
        let mut out = Vec::new();
        // Keyring items to look up: (ref, names).
        let mut want_apps: Vec<(usize, Vec<String>)> = Vec::new();
        {
            let c = self.client.lock().await;
            self.ensure_live()?;
            let mut by_vault: HashMap<VaultId, Vec<(usize, ItemId)>> = HashMap::new();
            for (i, r) in refs.iter().enumerate() {
                if let (Ok(v), Ok(id)) = (parse_vault(&r.vault), parse_item(&r.id)) {
                    by_vault.entry(v).or_default().push((i, id));
                }
            }
            for (v, wanted) in by_vault {
                let Ok(ovs) = c.overviews(&v) else {
                    continue;
                };
                let ovs: HashMap<ItemId, Overview> = ovs.into_iter().collect();
                for (i, id) in wanted {
                    let Some(ov) = ovs.get(&id) else {
                        continue;
                    };
                    if super::quick_anchor::is_daemon_record(&c, &v, ov) {
                        continue;
                    }
                    match &ov.body {
                        OverviewBody::Login(l) => {
                            let Some(ic) = l.valid_icon() else {
                                continue;
                            };
                            let hash = icon_hash(&ic.png);
                            let px = match self.icons.get(&id, &hash) {
                                Some(px) => px,
                                None => {
                                    let Ok(p) = decode_stored(&ic.png) else {
                                        continue;
                                    };
                                    let px = Arc::new(p);
                                    self.icons.put(id, hash, px.clone());
                                    px
                                }
                            };
                            out.extend(view(&refs[i], hex::encode(hash), &px));
                        }
                        _ if apps => {
                            let names = super::icons::app_names(ov);
                            if !names.is_empty() {
                                want_apps.push((i, names));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        #[cfg(unix)]
        if !want_apps.is_empty() {
            let found = self.app_icons(&want_apps).await;
            self.ensure_live()?;
            for ((i, _), (key, px)) in want_apps.iter().zip(found) {
                if let Some(px) = px {
                    out.extend(view(&refs[*i], key, &px));
                }
            }
        }
        #[cfg(not(unix))]
        drop(want_apps);
        Ok(out)
    }

    /// The app icons of `wanted` (in order, with their keys), from the cache or looked up on a
    /// blocking thread (the `.desktop` index is built once per unlock).
    #[cfg(unix)]
    async fn app_icons(
        &self,
        wanted: &[(usize, Vec<String>)],
    ) -> Vec<(String, Option<super::icons::Rgba>)> {
        let keyed: Vec<(String, &Vec<String>)> = wanted
            .iter()
            .map(|(_, n)| (super::icons::app_key(n), n))
            .collect();
        let misses: Vec<(String, Vec<String>)> = {
            let mut seen = std::collections::HashSet::new();
            keyed
                .iter()
                .filter(|(k, _)| self.icons.app(k).is_none() && seen.insert(k.clone()))
                .map(|(k, n)| (k.clone(), (*n).clone()))
                .collect()
        };
        let fresh = if misses.is_empty() {
            HashMap::new()
        } else {
            super::icons::look_up_apps(self.icons.apps(), misses).await
        };
        keyed
            .into_iter()
            .map(|(k, _)| {
                let px = fresh
                    .get(&k)
                    .cloned()
                    .or_else(|| self.icons.app(&k))
                    .flatten();
                (k, px)
            })
            .collect()
    }

    /// Removes a login's stored icon ([`pvault_native::ipc::Request::RemoveItemIcon`]): an
    /// ordinary edit. `Ok(())` also when it had none.
    pub async fn remove_item_icon(&self, item: &str) -> Result<(), IpcError> {
        let id = parse_item(item)?;
        let mut c = self.client.lock().await;
        locate(&c, &id)?;
        if let Err(e) = c.remove_item_icon(id).await {
            return Err(self.note_error(&c, &e).await);
        }
        self.save(&c)?;
        self.changed(&c);
        Ok(())
    }

    /// Removes one field correction ([`pvault_native::ipc::Request::RemoveFieldCorrection`],
    /// form-fill §10.5): an ordinary edit through the core; nothing to do when it isn't there.
    pub async fn remove_field_correction(
        &self,
        item: &str,
        correction: &str,
    ) -> Result<(), IpcError> {
        let id = parse_item(item)?;
        let cid = pvault_core::model::CorrectionId::from_b64url(correction)
            .map_err(|_| IpcError::new(ErrorCode::BadRequest, "bad correction id"))?;
        let mut c = self.client.lock().await;
        let v = locate(&c, &id)?;
        if let Err(e) = c.remove_field_correction(v, id, cid).await {
            return Err(self.note_error(&c, &e).await);
        }
        self.save(&c)?;
        self.changed(&c);
        Ok(())
    }

    /// The paired extension's `set_never_save` (D115, form-fill §13.2): `url`'s host on the account's
    /// list or off it, committed through the core. `true` when it changed.
    pub(crate) async fn set_never_save(&self, url: &str, on: bool) -> Result<bool, IconFail> {
        let mut c = self.client.lock().await;
        if self.is_dead() {
            return Err(IconFail::Code("locked"));
        }
        match c.set_never_save(url, on).await {
            Ok(None) => Ok(false),
            Ok(Some(_)) => {
                self.save(&c).map_err(IconFail::Ipc)?;
                self.changed(&c);
                Ok(true)
            }
            Err(ClientError::NeverSave(code)) => Err(IconFail::Code(code)),
            Err(e) => Err(IconFail::Ipc(self.note_error(&c, &e).await)),
        }
    }

    /// The paired extension's `set_item_icon` (D65): `vault_id` / `item` as the extension names
    /// them, `page_url` the tab's top-level page, `png` the untrusted favicon bytes. The core
    /// checks the host rule, the item and the PNG ([`pvault_core::client::Client::
    /// set_item_icon_prepare`]); `limiter` (the connection's) is checked before anything is
    /// decoded and counts only a write that will go out. [`IconSet::Fresh`] / [`IconSet::Same`]: nothing to write. Never prompts.
    pub(crate) async fn set_item_icon_from_page(
        &self,
        vault_id: &VaultId,
        item: ItemId,
        page_url: &str,
        png: &[u8],
        now: u64,
        limiter: &Mutex<pvault_core::icon::IconRateLimiter>,
    ) -> Result<IconSet, IconFail> {
        let mut c = self.client.lock().await;
        if self.is_dead() {
            return Err(IconFail::Code("locked"));
        }
        match locate(&c, &item) {
            Ok(v) if v == *vault_id => {}
            _ => return Err(IconFail::Code("unknown_item")),
        }
        let code = |e: &ClientError| -> IconFail {
            match e {
                ClientError::UnknownItem | ClientError::UnknownVault => {
                    IconFail::Code("unknown_item")
                }
                ClientError::Locked | ClientError::NotSignedIn => IconFail::Code("locked"),
                ClientError::ReadOnlyItem => IconFail::Code("read_only_item"),
                ClientError::Core(_) if e.code().starts_with("icon_") => IconFail::Code(e.code()),
                _ => IconFail::Code("internal"),
            }
        };
        // The rate limit first, so a refused attempt decodes nothing (counted only below).
        lock(limiter)
            .check(&item, now)
            .map_err(|e| IconFail::Code(e.code()))?;
        let w = match c.set_item_icon_prepare(item, page_url, png, now) {
            Ok(Some(w)) => w,
            // Every check passed: a stale icon means the bytes were the same, else it is current.
            Ok(None) if c.item_icon_wanted(&item, page_url, now) => return Ok(IconSet::Same),
            Ok(None) => return Ok(IconSet::Fresh),
            Err(e) => return Err(code(&e)),
        };
        lock(limiter)
            .try_acquire(w.item_id(), now)
            .map_err(|e| IconFail::Code(e.code()))?;
        if let Err(e) = c.commit_item_icon(w).await {
            return Err(IconFail::Ipc(self.note_error(&c, &e).await));
        }
        self.save(&c).map_err(IconFail::Ipc)?;
        self.changed(&c);
        Ok(IconSet::Written)
    }

    /// The paired extension's `add_field_correction` (form-fill §10.6): every write rule of
    /// [`pvault_core::formfill::teach`] through the core
    /// ([`pvault_core::client::Client::add_field_correction_prepare`]: https, the item a match for
    /// `url`, a login this reader may edit, not trashed or archived, a writable vault, a valid anchor
    /// and a fitting kind, ≤ 32), then the connection's `limiter` (counted only for a write that goes
    /// out). Never prompts, D24 items included. Refusals are codes ([`IconFail::Code`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn add_field_correction_from_page(
        &self,
        matcher: &pvault_core::matcher::Matcher,
        vault_id: VaultId,
        item: ItemId,
        url: &str,
        top_url: Option<&str>,
        anchor: pvault_core::formfill::FieldAnchor,
        kind: &str,
        now: u64,
        limiter: &Mutex<pvault_core::formfill::teach::CorrectionRateLimiter>,
    ) -> Result<(), IconFail> {
        let mut c = self.client.lock().await;
        if self.is_dead() {
            return Err(IconFail::Code("locked"));
        }
        match locate(&c, &item) {
            Ok(v) if v == vault_id => {}
            _ => return Err(IconFail::Code("unknown_item")),
        }
        let w = c
            .add_field_correction_prepare(matcher, vault_id, item, url, top_url, anchor, kind, now)
            .map_err(|e| match &e {
                ClientError::UnknownItem | ClientError::UnknownVault => {
                    IconFail::Code("unknown_item")
                }
                ClientError::Locked | ClientError::NotSignedIn => IconFail::Code("locked"),
                ClientError::ReadOnlyItem => IconFail::Code("read_only_item"),
                ClientError::Core(_)
                    if matches!(
                        e.code(),
                        "not_https"
                            | "no_match"
                            | "read_only_item"
                            | "bad_anchor"
                            | "too_many"
                            | "rate_limited"
                    ) =>
                {
                    IconFail::Code(e.code())
                }
                _ => IconFail::Code("internal"),
            })?;
        lock(limiter)
            .try_acquire(now)
            .map_err(|e| IconFail::Code(e.code()))?;
        if let Err(e) = c.commit_field_correction(w).await {
            return Err(IconFail::Ipc(self.note_error(&c, &e).await));
        }
        self.save(&c).map_err(IconFail::Ipc)?;
        self.changed(&c);
        Ok(())
    }
}

impl<T: super::DaemonTransport> Vault<T> {
    /// D72: a device-local settings file in the data dir, tagged under this unlock's `KEK` and
    /// **anchored** like the lock policy (review M1): `v2 <g> <hex tag> <body>`, one line, the tag
    /// an HMAC over `"<g> <body>"`, the generation `g` recorded in this device's record in the
    /// Keyring vault (`quick_anchor::Record`). A file is current only if its tag verifies and `g` is
    /// at least the record's and `floor` (the RAM floor). Anything else (missing, malformed,
    /// edited, an older copy, no record, a record that doesn't parse, a vault that can't be read
    /// now) is [`AnchoredFile::Rejected`] or [`AnchoredFile::Missing`]: the caller fails closed.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) async fn load_anchored_file(
        &self,
        name: &str,
        label: &[u8],
        rec: super::quick_anchor::Record,
        floor: u64,
    ) -> AnchoredFile {
        use hmac::Mac;
        let Some(raw) = self.store.load_data_file(name).ok().flatten() else {
            return AnchoredFile::Missing;
        };
        let Some((g, tagged, body, tag)) = String::from_utf8(raw)
            .ok()
            .and_then(|l| parse_anchored(l.trim_end_matches('\n')))
        else {
            return AnchoredFile::Rejected;
        };
        let Some(mac) = self.settings_mac(label, &tagged).await else {
            return AnchoredFile::Rejected;
        };
        if mac.verify_slice(&tag).is_err() {
            return AnchoredFile::Rejected;
        }
        // The record is written before the file: no record, or one below `g`'s file being
        // older, fails closed.
        match super::quick_anchor::read(self, rec).await {
            Some(Ok(Some(a))) if g >= a && g >= floor => AnchoredFile::Current(g, body),
            _ => AnchoredFile::Rejected,
        }
    }

    /// Writes [`load_anchored_file`](Self::load_anchored_file)'s file with a new generation above
    /// the file's (if it verifies), the record's and `floor`: the record first, then the file.
    /// Returns the generation. If the record can't be written, the old file is deleted (an older,
    /// looser copy can't stay current) and the error returned.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) async fn save_anchored_file(
        &self,
        name: &str,
        label: &[u8],
        rec: super::quick_anchor::Record,
        body: &str,
        floor: u64,
    ) -> Result<u64, IpcError> {
        use hmac::Mac;
        if body.contains('\n') {
            return Err(internal("a settings body must be one line"));
        }
        let anchored = match super::quick_anchor::read(self, rec).await {
            Some(Ok(a)) => a.unwrap_or(0),
            _ => return Err(internal("the settings record in the vault can't be read")),
        };
        let mut file = 0;
        if let Some((g, tagged, _, tag)) = self
            .store
            .load_data_file(name)
            .ok()
            .flatten()
            .and_then(|r| String::from_utf8(r).ok())
            .and_then(|l| parse_anchored(l.trim_end_matches('\n')))
            && let Some(mac) = self.settings_mac(label, &tagged).await
            && mac.verify_slice(&tag).is_ok()
        {
            file = g;
        }
        let g = file
            .max(anchored)
            .max(floor)
            .checked_add(1)
            .ok_or_else(|| internal("the settings generation is exhausted"))?;
        if let Err(e) = super::quick_anchor::write(self, rec, g).await {
            let _ = self.store.remove_data_file(name);
            return Err(e);
        }
        self.write_anchored(name, label, g, body).await?;
        Ok(g)
    }

    /// Writes the file at generation `g` as it is (a re-tag after a master-password change: the
    /// record already holds `g`).
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) async fn write_anchored(
        &self,
        name: &str,
        label: &[u8],
        g: u64,
        body: &str,
    ) -> Result<(), IpcError> {
        use hmac::Mac;
        let tagged = format!("{g} {body}");
        let mac = self
            .settings_mac(label, &tagged)
            .await
            .ok_or_else(|| IpcError::new(ErrorCode::Locked, "the vault is locked"))?;
        let tag = hex::encode(mac.finalize().into_bytes());
        self.store
            .save_data_file(name, format!("v2 {g} {tag} {body}\n").as_bytes())
            .map_err(|e| internal(e.to_string()))
    }
}

/// What [`Vault::load_anchored_file`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) enum AnchoredFile {
    /// No file.
    Missing,
    /// A current file: its generation and body.
    Current(u64, String),
    /// A file that doesn't verify, is older than the record, or has no record.
    Rejected,
}

/// Parses `v2 <g> <hex tag> <body>`: the generation, the tagged text (`<g> <body>`), the body and
/// the tag.
#[cfg_attr(not(unix), allow(dead_code))]
fn parse_anchored(line: &str) -> Option<(u64, String, String, [u8; 32])> {
    let rest = line.strip_prefix("v2 ")?;
    let (g_text, rest) = rest.split_once(' ')?;
    let (hex_tag, body) = rest.split_once(' ')?;
    let g: u64 = g_text.parse().ok()?;
    // Canonical only (no sign, no leading zeros): the tag covers what we would write.
    if g.to_string() != g_text || body.contains('\n') {
        return None;
    }
    let mut tag = [0u8; 32];
    hex::decode_to_slice(hex_tag, &mut tag).ok()?;
    Some((g, format!("{g} {body}"), body.to_owned(), tag))
}

/// The loosening evidence for the stored account policy: the core's resolver
/// (`Client::policy_evidence`, IP-9 review M2), with this daemon's trusted set.
async fn policy_evidence<T: Transport>(
    c: &mut DaemonClient<T>,
    store: &Store,
) -> Option<pvault_core::policy::LooseningEvidence> {
    Box::pin(c.policy_evidence(store)).await
}
