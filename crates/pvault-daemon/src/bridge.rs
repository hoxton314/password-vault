//! The glue between the daemon's session and its two other front doors: the Secret Service
//! ([`KeyringBridge`], a [`KeyringStore`] over this device's own Keyring vault plus the shared one,
//! D73) and the ssh-agent
//! ([`SshBridge`], an [`SshKeySource`] and [`Approver`] over the `ssh_key` items).
//!
//! - **Lock state.** [`LockWatch`] follows the daemon's events: unlocked after `Unlocked`, locked
//!   after `Locked` or any status that isn't `Unlocked`; every unlock gets a new epoch (ssh-agent
//!   "once per unlock" approvals never outlive a lock), and `ItemsChanged` bumps the Secret
//!   Service's generation counter.
//! - **Unlock from the prompt (D61, TM-R21).** Both bridges use [`Daemon::vault`] (never waits);
//!   a locked vault is `Locked` to the caller. The Secret Service and the agent do their own
//!   waiting, and tell the daemon that an app waits ([`Daemon::unlock_needed`]): its prompt
//!   window asks for the PIN or master password. When that window can't open, the [`Nudge`] (if
//!   one is set with [`LockWatch::set_nudge`]) opens the vault window and shows a notification
//!   instead, rate-limited per lock period.
//! - **Approvals (D46).** Both go through [`DaemonBackend::approve`] inside
//!   [`crate::daemon::as_approval`]: the prompt to the prompt overlay (a floating dialog
//!   window; the vault window if the overlay can't open) and a YubiKey touch. Every
//!   approval of the daemon's modules (Secret Service, ssh-agent, hotkey fill, keyring import)
//!   passes [`approval_gate`] first, so only one touch prompt is open at a
//!   time and a touch can't be raced to answer another module's request (P3B-8). An approval that
//!   waited at the gate is dropped if the vault locked meanwhile (TM-R19).
//! - **D63, keyring until reboot.** With the switch on, the Keyring vault stays readable after the
//!   vault locks for the idle timer, the screen lock or suspend ([`crate::keyring_keep`]): the
//!   Secret Service then reads a snapshot of it ([`StoreState::read_only`]), while writes and new
//!   approvals wait for the owner to unlock. Apps a touch approved are remembered
//!   ([`KeyringStore::remember`]) and get those items with no touch, across reboots.

use std::sync::Arc;

use pvault_core::client::ItemEdit;
use pvault_core::encoding::{ItemId as CoreItemId, VaultId};
use pvault_core::model::{
    CommonDetails, CommonOverview, Details, DetailsBody, KeyringSecretDetails,
    KeyringSecretOverview, MAX_KEYRING_ATTRIBUTE_NAME_CHARS, MAX_KEYRING_ATTRIBUTE_VALUE_CHARS,
    MAX_KEYRING_ATTRIBUTES, MAX_KEYRING_CONTENT_TYPE_CHARS, Overview, OverviewBody,
    SecureNoteDetails,
};
use pvault_core::secret::SecretString;
use pvault_native::ipc::{ErrorCode, Event, IpcError, PromptKind, SessionState, SyncProblem};
use tokio::sync::{broadcast, watch};

use crate::backend::keyring_vaults;
use crate::backend::{DaemonBackend, DaemonClient, DaemonTransport, Vault};
use crate::daemon::{Backend as _, Daemon, LivePrompt, as_approval};
use crate::keyring_keep::{KeyringSnapshot, SnapshotItem, anchor_body, anchor_title, parse_anchor};
use crate::notify::Notices;
use crate::nudge::{self, Nudge};
use crate::secret_service::store::keyring_label;
use crate::secret_service::{
    Access, Approval as SsAnswer, ApprovalRequest as SsApproval, Attributes, CallerInfo,
    FailedWrite, ItemId, ItemMeta, ItemUpdate, KeyringSecret, KeyringStore, NewItem, StoreError,
    StoreState,
};
use crate::ssh_agent::{
    ApprovalRequest as SshApproval, Approver, Decision, LockState, SourceError, SshKeyId,
    SshKeyInfo, SshKeySource,
};

/// The name of the vault the Secret Service exposes (TM-R21: the only one).
pub const KEYRING_VAULT: &str = pvault_core::client::KEYRING_VAULT_NAME;

type D<T> = Daemon<DaemonBackend<T>>;

fn now_ms() -> u64 {
    crate::backend::wall_clock_ms()
}

// --- approvals ------------------------------------------------------------------------------------

/// One D46 approval at a time, daemon-wide (P3B-8): one prompt, one CTAP request, so the touch the
/// owner gives answers the request the prompt shows. Fair (FIFO).
pub struct ApprovalGate(tokio::sync::Mutex<()>);

impl ApprovalGate {
    /// A new gate.
    pub const fn new() -> Self {
        Self(tokio::sync::Mutex::const_new(()))
    }

    /// Waits for the turn; the approval runs while the guard lives.
    pub async fn enter(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.0.lock().await
    }
}

impl Default for ApprovalGate {
    fn default() -> Self {
        Self::new()
    }
}

/// The daemon's gate (one daemon per process). The IPC reveal approvals should take it too.
pub fn approval_gate() -> &'static ApprovalGate {
    static GATE: ApprovalGate = ApprovalGate::new();
    &GATE
}

/// Runs a D46 approval behind [`approval_gate`], only while `vault` is still the daemon's unlocked
/// vault (an approval queued before a lock is dropped, TM-R19).
async fn gated_approve<T: DaemonTransport>(
    daemon: &D<T>,
    vault: &Arc<Vault<T>>,
    kind: PromptKind,
) -> Result<(), IpcError> {
    gated_approve_live(daemon, vault, kind, None).await
}

/// [`gated_approve`] for a prompt whose content can grow while it is open (D62).
async fn gated_approve_live<T: DaemonTransport>(
    daemon: &D<T>,
    vault: &Arc<Vault<T>>,
    kind: PromptKind,
    live: Option<LivePrompt>,
) -> Result<(), IpcError> {
    let _turn = approval_gate().enter().await;
    let same = daemon.vault().is_some_and(|v| Arc::ptr_eq(&v, vault));
    if !same {
        return Err(IpcError::new(
            ErrorCode::Locked,
            "the vault locked before the approval",
        ));
    }
    daemon
        .backend()
        .approve_live(vault, daemon.prompter(), kind, live)
        .await?;
    if daemon.vault().is_some_and(|v| Arc::ptr_eq(&v, vault)) {
        Ok(())
    } else {
        Err(IpcError::new(
            ErrorCode::Locked,
            "the vault locked during the approval",
        ))
    }
}

// --- lock state -----------------------------------------------------------------------------------

/// The daemon's lock state as both bridges need it. Start one per daemon with [`LockWatch::start`].
#[derive(Clone)]
pub struct LockWatch {
    keyring: watch::Sender<StoreState>,
    ssh: watch::Sender<LockState>,
    nudge: Arc<std::sync::OnceLock<Nudge>>,
    notices: Arc<std::sync::OnceLock<Notices>>,
}

impl LockWatch {
    /// Follows `daemon`'s events from now on (spawns a task).
    pub fn start<T: DaemonTransport>(daemon: &Arc<D<T>>) -> Self {
        let unlocked = daemon.vault().is_some();
        let held = daemon.keyring_keep().is_held();
        let (keyring, _) = watch::channel(StoreState {
            unlocked: unlocked || held,
            generation: 0,
            epoch: 0,
            read_only: !unlocked && held,
        });
        let (ssh, _) = watch::channel(unlocked.then_some(1));
        let this = Self {
            keyring,
            ssh,
            nudge: Arc::default(),
            notices: Arc::default(),
        };
        let w = this.clone();
        let d = daemon.clone();
        let mut events = daemon.subscribe();
        tokio::spawn(async move {
            // D63: whether the daemon keeps the Keyring open (decided before the lock's events go
            // out, so it is current when they arrive).
            let held = |d: &Arc<D<T>>| d.keyring_keep().is_held();
            loop {
                match events.recv().await {
                    Ok(Event::Unlocked) => w.set(true, false),
                    Ok(Event::Locked { .. }) => w.set(false, held(&d)),
                    Ok(Event::StateChanged(s)) if s.state != SessionState::Unlocked => {
                        w.set(false, held(&d));
                    }
                    Ok(Event::ItemsChanged) => {
                        w.keyring.send_modify(|s| s.generation += 1);
                        d.refresh_keyring();
                    }
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        // Events were lost, maybe a lock and an unlock: treat it as both, so no
                        // approval or cached key outlives a lock we didn't see (P3B-11).
                        w.set(false, false);
                        w.set(d.vault().is_some(), held(&d));
                        w.keyring.send_modify(|s| s.generation += 1);
                        d.refresh_keyring();
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
        });
        this
    }

    /// The Secret Service's lock state (what [`Nudge::start`] follows).
    pub fn keyring_state(&self) -> watch::Receiver<StoreState> {
        self.keyring.subscribe()
    }

    /// Sets the unlock nudge both bridges tell when an app starts waiting (once; later calls are
    /// ignored).
    pub fn set_nudge(&self, n: Nudge) {
        let _ = self.nudge.set(n);
    }

    /// Sets where both bridges say what failed (D123; once, later calls are ignored).
    pub fn set_notices(&self, n: Notices) {
        let _ = self.notices.set(n);
    }

    fn say(&self, summary: &'static str, body: String) {
        if let Some(n) = self.notices.get() {
            n.say(summary, body);
        }
    }

    fn nudge(&self, app: String) {
        if let Some(n) = self.nudge.get() {
            n.waiting(app);
        }
    }

    /// An app waits for the locked vault: the D61 unlock prompt
    /// ([`Daemon::unlock_needed`]), with the nudge as its fallback.
    fn unlock_needed<T: DaemonTransport>(
        &self,
        daemon: &Arc<D<T>>,
        app: String,
        wants: &str,
        unverified: Option<String>,
    ) {
        let me = self.clone();
        let name = app.clone();
        daemon.unlock_needed(
            crate::unlock_prompt::UnlockAsk {
                requester: app,
                wants: wants.to_owned(),
                unverified,
            },
            Box::new(move || me.nudge(name)),
        );
    }

    /// `unlocked`: the vault; `held`: D63 keeps the Keyring open while the vault is locked. The
    /// Keyring's lock state (and epoch) only moves when it opens or closes; moving between the
    /// unlocked vault and the kept Keyring changes [`StoreState::read_only`] only, so the
    /// approvals given meanwhile stay.
    fn set(&self, unlocked: bool, held: bool) {
        let open = unlocked || held;
        let read_only = !unlocked && held;
        self.keyring.send_if_modified(|s| {
            let mut changed = false;
            if s.unlocked != open {
                s.unlocked = open;
                s.generation += 1;
                s.epoch += 1;
                changed = true;
            }
            if s.read_only != read_only {
                s.read_only = read_only;
                changed = true;
            }
            changed
        });
        self.ssh.send_if_modified(|s| match (*s, unlocked) {
            (None, true) => {
                // A new epoch per unlock; epochs only grow.
                *s = Some(EPOCH.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1);
                true
            }
            (Some(_), false) => {
                *s = None;
                true
            }
            _ => false,
        });
    }
}

static EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

// --- Secret Service -------------------------------------------------------------------------------

/// [`KeyringStore`] over this device's own Keyring vault plus the shared one (D73, data-model §19;
/// the own vault is created on the first write).
pub struct KeyringBridge<T: DaemonTransport> {
    daemon: Arc<D<T>>,
    lock: LockWatch,
}

impl<T: DaemonTransport> KeyringBridge<T> {
    /// A bridge over `daemon`.
    pub fn new(daemon: Arc<D<T>>, lock: LockWatch) -> Self {
        Self { daemon, lock }
    }

    fn vault(&self) -> Result<Arc<Vault<T>>, StoreError> {
        self.daemon.vault().ok_or(StoreError::Locked)
    }

    /// The unlocked vault, or (D63) the Keyring kept open while the vault is locked.
    fn reader(&self) -> Result<Reader<T>, StoreError> {
        if let Some(v) = self.daemon.vault() {
            return Ok(Reader::Vault(v));
        }
        let keep = self.daemon.keyring_keep();
        if keep.is_held()
            && let Some(s) = keep.snapshot()
        {
            return Ok(Reader::Kept(s));
        }
        Err(StoreError::Locked)
    }

    /// The "how long" part of an approval prompt (D63: whether the app will be remembered).
    fn approval_scope(&self, caller: &CallerInfo) -> String {
        if self.daemon.keyring_keep().enabled() != Some(true) {
            return DEFAULT_SCOPE.to_owned();
        }
        match caller.remember_identity() {
            Ok(_) => "this app is remembered for them: no touch next time, also after a reboot \
                      (remove it in Settings)"
                .to_owned(),
            Err(why) => format!(
                "for the asking connections only, until they close or the keyring closes (this \
                 app can't be remembered: {why})"
            ),
        }
    }
}

enum Reader<T: DaemonTransport> {
    Vault(Arc<Vault<T>>),
    Kept(Arc<KeyringSnapshot>),
}

/// D63 rollback: this device's generation record (`keyring_keep`, "Rollback"): `Ok(None)` = none,
/// `Err(())` = one that doesn't parse. `None` when the vault couldn't be read (the check waits for
/// the next rebuild). D73 (data-model §19.6): the highest record in any Keyring vault.
fn read_anchor<T: DaemonTransport>(c: &DaemonClient<T>) -> Option<Result<Option<u64>, ()>> {
    let l = keyring_vaults::layout(c)?;
    crate::backend::quick_anchor::combine(
        keyring_vaults::record_vaults(c, &l)
            .into_iter()
            .filter_map(|(v, required)| match anchor_items(c, &v) {
                Some(x) => Some(Some(x.1)),
                None if required => Some(None),
                None => None,
            }),
    )
}

/// The record items of this device in `v` (the highest one's id) and the recorded generation.
#[allow(clippy::type_complexity)]
fn anchor_items<T: DaemonTransport>(
    c: &DaemonClient<T>,
    v: &VaultId,
) -> Option<(Option<CoreItemId>, Result<Option<u64>, ()>)> {
    let title = anchor_title(c.device_state().device_id.as_bytes());
    let ovs = c.overviews(v).ok()?;
    let mut best: Option<(CoreItemId, u64)> = None;
    let mut bad: Option<CoreItemId> = None;
    for (id, ov) in ovs {
        if !matches!(ov.body, OverviewBody::SecureNote)
            || ov.common.trashed_at.is_some()
            || ov.common.title != title
        {
            continue;
        }
        let g = match c.item(v, &id).map(|(_, d)| d.body) {
            Ok(DetailsBody::SecureNote(n)) => parse_anchor(n.body.expose_secret()),
            _ => None,
        };
        match g {
            Some(g) if best.is_none_or(|(_, b)| g > b) => best = Some((id, g)),
            Some(_) => {}
            None => bad = Some(id),
        }
    }
    Some(match (best, bad) {
        (Some((id, g)), _) => (Some(id), Ok(Some(g))),
        (None, Some(id)) => (Some(id), Err(())),
        (None, None) => (None, Ok(None)),
    })
}

/// Records generation `g` in this device's record in its own Keyring vault, or (D73, §19.6) in the
/// unclaimed legacy vault while this device has no own vault (created with the vault otherwise).
async fn write_anchor<T: DaemonTransport>(vault: &Arc<Vault<T>>, g: u64) -> Result<(), StoreError> {
    let now = now_ms();
    let v = keyring_vaults::record_vault(vault)
        .await
        .map_err(own_store_err)?;
    let (item, edit) = {
        let c = vault.client().await;
        let det = Details::new(
            CommonDetails::default(),
            DetailsBody::SecureNote(SecureNoteDetails {
                body: SecretString::from_string(anchor_body(g)),
            }),
        );
        let existing = anchor_items(&c, &v)
            .ok_or_else(|| StoreError::Failed("the keyring vault can't be read".into()))?
            .0;
        let item_err =
            |e: pvault_core::client::Error| StoreError::Failed(format!("item: {}", e.code()));
        match existing {
            Some(id) => {
                let base = c.edit_base(&v, &id).map_err(|_| StoreError::NotFound)?;
                let (mut ov, _) = base.parts().map_err(core_err)?;
                ov.common.updated_at = now;
                (id, ItemEdit::update(base, &ov, &det).map_err(item_err)?)
            }
            None => {
                let title = anchor_title(c.device_state().device_id.as_bytes());
                let ov = Overview::new(CommonOverview::new(title, now), OverviewBody::SecureNote);
                let edit = ItemEdit::new_item(v, &ov, &det).map_err(item_err)?;
                (edit.item_id, edit)
            }
        }
    };
    vault
        .commit(v, item, vec![edit])
        .await
        .map(|_| ())
        .map_err(store_err)
}

fn own_store_err(e: keyring_vaults::OwnError) -> StoreError {
    match e {
        keyring_vaults::OwnError::Unclaimed => StoreError::Unclaimed,
        keyring_vaults::OwnError::Core(e) => core_err(e),
        keyring_vaults::OwnError::Save(e) => store_err(e),
    }
}

/// D73 after an unlock or change: warns (once per unlock, and in the status) while an unclaimed
/// pre-D73 Keyring vault exists, and renames this device's own vault after a device rename (§19.4,
/// §19.7).
async fn keyring_housekeeping<T: DaemonTransport>(daemon: &D<T>, vault: &Arc<Vault<T>>) {
    // Once per unlock: the lock epoch (bumped by every lock) + 1 marks the unlock handled.
    static WARNED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let this = *daemon.lock_epoch_watch().borrow() + 1;
    let mut c = vault.client().await;
    let Some(l) = keyring_vaults::layout(&c) else {
        return;
    };
    let pending = l.own.is_none() && !l.legacy.is_empty();
    daemon.set_keyring_claim_pending(pending);
    if pending {
        if WARNED.swap(this, std::sync::atomic::Ordering::Relaxed) != this {
            tracing::warn!(
                "keyring: the old Keyring vault isn't claimed yet; this device's Secret Service \
                 serves no own items until `pvault keyring claim` runs on the device it belongs to \
                 (D73)"
            );
        }
        return;
    }
    if l.own.is_none() {
        return;
    }
    // Once per unlock (a new vault object each time): the name comes from the server's list.
    static CHECKED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    if CHECKED.swap(this, std::sync::atomic::Ordering::Relaxed) == this {
        return;
    }
    let me = c.device_state().device_id;
    let name = match c.devices().await {
        Ok(ds) => match ds.into_iter().find(|d| d.device_id == me) {
            Some(d) => d.name,
            None => return,
        },
        Err(e) => {
            tracing::debug!(
                error = e.code(),
                "keyring: device list not available; rename later"
            );
            CHECKED.store(0, std::sync::atomic::Ordering::Relaxed);
            return;
        }
    };
    match c.rename_own_keyring_vault(&name).await {
        Ok(Some(_)) => {
            if vault.save(&c).is_ok() {
                vault.changed(&c);
            }
            tracing::info!("keyring: renamed this device's Keyring vault after a device rename");
        }
        Ok(None) => {}
        Err(e) => tracing::debug!(
            error = e.code(),
            "keyring: vault rename not done; retried later"
        ),
    }
}

/// Rebuilds the D63 snapshot of the Keyring vault from the unlocked vault (labels always, secrets
/// while the switch is on). An item whose secret doesn't open is left out (logged). First checks
/// the keyring-apps file's generation against the vault's record and brings the record up to date
/// (`keyring_keep`, "Rollback"). Ignored if the keep's epoch moved meanwhile (a lock, a close,
/// the switch turned off): a late rebuild never puts secrets back.
async fn refresh_keep<T: DaemonTransport>(daemon: &Arc<D<T>>) {
    let keep = daemon.keyring_keep().clone();
    let _turn = keep.refresh_turn().await;
    let mut epoch = keep.open_epoch();
    let Some(vault) = daemon.vault() else { return };
    keyring_housekeeping(daemon, &vault).await;
    let recorded = {
        let c = vault.client().await;
        read_anchor(&c)
    };
    if let Some(r) = recorded
        && let Some(b) = keep.anchor_checked(epoch, r)
    {
        daemon.backend().save_keyring_apps(&b);
        // The fail-closed reset moved the epoch (the switch is off now, so this rebuild carries
        // no secrets); a lock from here on still moves it again.
        epoch = keep.open_epoch();
    }
    if let Some(g) = keep.anchor_due() {
        match write_anchor(&vault, g).await {
            Ok(()) => keep.anchor_written(g),
            Err(e) => {
                tracing::warn!(error = %e, "keyring: the remembered-apps record wasn't written to the vault; retried at the next rebuild");
            }
        }
    }
    let with_secrets = keep.wants_secrets();
    let snapshot = {
        let c = vault.client().await;
        let mut items = Vec::new();
        // D73: the own vault plus the shared one, as the Secret Service exposes them.
        let Some(l) = keyring_vaults::layout(&c) else {
            return;
        };
        let Ok(exposed) = keyring_vaults::exposed(&c, &l) else {
            return;
        };
        {
            for e in exposed {
                let (v, id, ov) = (e.vault, e.id, e.overview);
                let Some(meta) = meta(&id, &ov) else { continue };
                let secret = if with_secrets {
                    match c.item(&v, &id).map(|(_, d)| d.body) {
                        Ok(DetailsBody::KeyringSecret(d)) => Some(KeyringSecret {
                            value: d.secret.clone_secret(),
                            content_type: d.content_type.clone(),
                        }),
                        _ => {
                            tracing::warn!("keyring: an item could not be opened; it is not kept");
                            continue;
                        }
                    }
                } else {
                    None
                };
                items.push(SnapshotItem { meta, secret });
            }
        }
        KeyringSnapshot { items }
    };
    // Only from the vault that is still the daemon's (a lock meanwhile wiped it; the epoch check
    // in `set_snapshot` catches the rest, under the keep's own lock).
    if !vault.is_dead() && daemon.vault().is_some_and(|v| Arc::ptr_eq(&v, &vault)) {
        keep.set_snapshot(epoch, snapshot);
    }
}

/// What the owner reads when an app's keyring write failed (D123): what, for whom, why, and what to do.
fn write_failed_line(
    app: &str,
    write: FailedWrite,
    label: &str,
    status: &pvault_native::ipc::SessionStatus,
) -> String {
    let what = match write {
        FailedWrite::Save => "save",
        FailedWrite::Delete => "delete",
    };
    let label = nudge::plain(label);
    let label = if label.is_empty() {
        "a secret".to_owned()
    } else {
        format!("'{label}'")
    };
    let app = if app.is_empty() { "an app" } else { app };
    let why = if status.state != SessionState::Unlocked {
        "the vault was locked. Unlock it and try again."
    } else {
        match status.sync.and_then(|s| s.reason) {
            Some(SyncProblem::Unreachable) => {
                "the server can't be reached. Try again when it is back."
            }
            Some(SyncProblem::Session) => "the server wants you to sign in again. Lock and unlock.",
            _ if status.keyring_claim_pending => {
                "this computer has no keyring of its own yet. Run: pvault keyring claim"
            }
            _ => "the server didn't take it. Try again.",
        }
    };
    format!("Couldn't {what} {label} for {app}: {why}")
}

fn store_err(e: IpcError) -> StoreError {
    match e.code {
        ErrorCode::Locked => StoreError::Locked,
        ErrorCode::NotFound => StoreError::NotFound,
        _ => StoreError::Failed(e.message),
    }
}

fn core_err(e: pvault_core::client::Error) -> StoreError {
    StoreError::Failed(format!("vault: {}", e.code()))
}

/// The D-Bus item id of a vault item: the 16 id bytes in hex (`[0-9a-f]{32}`).
fn ss_id(id: &CoreItemId) -> ItemId {
    ItemId::new(hex::encode(id.as_bytes())).unwrap_or_else(|_| unreachable!("hex is a valid id"))
}

fn core_id(id: &ItemId) -> Result<CoreItemId, StoreError> {
    let bytes: [u8; 16] = hex::decode(id.as_str())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(StoreError::NotFound)?;
    Ok(CoreItemId::from_bytes(bytes))
}

/// The exposed items' metadata (D73: own + shared, clash-filtered); `own_only` = the own vault's.
fn exposed_metas<T: DaemonTransport>(
    c: &DaemonClient<T>,
    own_only: bool,
) -> Result<Vec<ItemMeta>, StoreError> {
    let Some(l) = keyring_vaults::layout(c) else {
        return Err(StoreError::Failed(
            "the keyring vaults can't be read".into(),
        ));
    };
    Ok(keyring_vaults::exposed(c, &l)
        .map_err(core_err)?
        .iter()
        .filter(|e| !own_only || !e.shared)
        .filter_map(|e| meta(&e.id, &e.overview))
        .collect())
}

fn meta(id: &CoreItemId, ov: &Overview) -> Option<ItemMeta> {
    let OverviewBody::KeyringSecret(k) = &ov.body else {
        return None;
    };
    if ov.common.trashed_at.is_some() {
        return None;
    }
    Some(ItemMeta {
        id: ss_id(id),
        label: ov.common.title.clone(),
        attributes: k.attributes.clone(),
        created: ov.common.created_at / 1000,
        modified: ov.common.updated_at / 1000,
    })
}

/// The model's limits (data-model §2.10), checked here so a caller gets `InvalidArgs` instead of
/// a failed commit.
fn check_attributes(a: &Attributes) -> Result<(), StoreError> {
    let ok = a.len() <= MAX_KEYRING_ATTRIBUTES
        && a.iter().all(|(k, v)| {
            k.chars().count() <= MAX_KEYRING_ATTRIBUTE_NAME_CHARS
                && v.chars().count() <= MAX_KEYRING_ATTRIBUTE_VALUE_CHARS
        });
    ok.then_some(()).ok_or(StoreError::Invalid("attributes"))
}

fn check_content_type(ct: &str) -> Result<(), StoreError> {
    (ct.chars().count() <= MAX_KEYRING_CONTENT_TYPE_CHARS)
        .then_some(())
        .ok_or(StoreError::Invalid("content type"))
}

impl<T: DaemonTransport> KeyringStore for KeyringBridge<T> {
    fn prompt_label(&self, id: &ItemId, label: &str) -> String {
        // C3: the label before another app's rename this lock period through daemon IPC (the
        // D-Bus Label setter needs a touch-approved write grant, so it isn't recorded).
        match (core_id(id), self.daemon.vault()) {
            (Ok(item), Some(vault)) => vault.prompt_title(&item, label),
            _ => label.to_owned(),
        }
    }

    fn state(&self) -> watch::Receiver<StoreState> {
        self.lock.keyring.subscribe()
    }

    /// A read from the vault that the lock wiped meanwhile is not an answer: a wiped client has
    /// no vaults, so the list would come back empty (and the service would drop every item's
    /// D-Bus object; this was the flaky `keyring_until_reboot` failure). The read is done again
    /// from what the daemon has now (the kept Keyring, or `Locked`).
    async fn list(&self) -> Result<Vec<ItemMeta>, StoreError> {
        for _ in 0..MAX_REREADS {
            let vault = match self.reader()? {
                Reader::Vault(v) => v,
                Reader::Kept(s) => return Ok(s.items.iter().map(|i| i.meta.clone()).collect()),
            };
            let out = {
                let c = vault.client().await;
                exposed_metas(&c, false)
            };
            if !vault.is_dead() {
                return out;
            }
        }
        Err(StoreError::Locked)
    }

    async fn get_secret(&self, id: &ItemId) -> Result<KeyringSecret, StoreError> {
        let item = core_id(id)?;
        for _ in 0..MAX_REREADS {
            let vault = match self.reader()? {
                Reader::Vault(v) => v,
                Reader::Kept(s) => {
                    return s
                        .items
                        .iter()
                        .find(|i| &i.meta.id == id)
                        .and_then(|i| i.secret.as_ref())
                        .map(KeyringSecret::clone_secret)
                        .ok_or(StoreError::NotFound);
                }
            };
            let out = {
                let c = vault.client().await;
                keyring_vaults::layout(&c)
                    .and_then(|l| keyring_vaults::find_exposed(&c, &l, &item))
                    .and_then(|e| c.item(&e.vault, &item).ok())
                    .and_then(|(_, det)| match det.body {
                        DetailsBody::KeyringSecret(ref d) => Some(KeyringSecret {
                            value: d.secret.clone_secret(),
                            content_type: d.content_type.clone(),
                        }),
                        _ => None,
                    })
                    .ok_or(StoreError::NotFound)
            };
            // As in `list` (also: no secret leaves a vault the lock wiped, TM-R19).
            if !vault.is_dead() {
                return out;
            }
        }
        Err(StoreError::Locked)
    }

    async fn create(&self, item: NewItem) -> Result<ItemMeta, StoreError> {
        check_attributes(&item.attributes)?;
        check_content_type(&item.secret.content_type)?;
        let _turn = keyring_vaults::write_turn().await;
        let vault = self.vault()?;
        let now = now_ms();
        // D73: always the own vault (data-model §19.3).
        let v = keyring_vaults::ensure_own(&vault)
            .await
            .map_err(own_store_err)?;
        let device = vault.client().await.device_state().device_id;
        let mut common = CommonOverview::new(keyring_label(&item.label), now);
        if let Some(t) = item.created {
            common.created_at = t.saturating_mul(1000);
        }
        if let Some(t) = item.modified {
            common.updated_at = t.saturating_mul(1000);
        }
        common.updated_by = Some(device);
        let ov = Overview::new(
            common,
            OverviewBody::KeyringSecret(KeyringSecretOverview {
                attributes: item.attributes,
            }),
        );
        let det = Details::new(
            CommonDetails::default(),
            DetailsBody::KeyringSecret(KeyringSecretDetails {
                secret: item.secret.value,
                content_type: item.secret.content_type,
            }),
        );
        let edit = ItemEdit::new_item(v, &ov, &det)
            .map_err(|e| StoreError::Failed(format!("item: {}", e.code())))?;
        let id = edit.item_id;
        vault.commit(v, id, vec![edit]).await.map_err(store_err)?;
        meta(&id, &ov).ok_or_else(|| StoreError::Failed("item".into()))
    }

    async fn update(&self, id: &ItemId, update: ItemUpdate) -> Result<ItemMeta, StoreError> {
        if let Some(a) = &update.attributes {
            check_attributes(a)?;
        }
        if let Some(s) = &update.secret {
            check_content_type(&s.content_type)?;
        }
        let item = core_id(id)?;
        // One turn from the lookup to the commit: two changes of one shared item at once make one
        // copy; the second then finds the shared item hidden (NotFound).
        let _turn = keyring_vaults::write_turn().await;
        let vault = self.vault()?;
        let (v, shared) = {
            let c = vault.client().await;
            let l = keyring_vaults::layout(&c).ok_or(StoreError::NotFound)?;
            let e = keyring_vaults::find_exposed(&c, &l, &item).ok_or(StoreError::NotFound)?;
            (e.vault, e.shared)
        };
        // D73 copy-on-write: a shared item stays as it is; the change becomes an own item.
        let own = if shared {
            Some(
                keyring_vaults::ensure_own(&vault)
                    .await
                    .map_err(own_store_err)?,
            )
        } else {
            None
        };
        let (target, edit, ov) = {
            let c = vault.client().await;
            let base = c.edit_base(&v, &item).map_err(|_| StoreError::NotFound)?;
            let (mut ov, mut det) = base.parts().map_err(core_err)?;
            let (OverviewBody::KeyringSecret(o), DetailsBody::KeyringSecret(d)) =
                (&mut ov.body, &mut det.body)
            else {
                return Err(StoreError::NotFound);
            };
            if let Some(a) = update.attributes {
                o.attributes = a;
            }
            if let Some(s) = update.secret {
                d.secret = s.value;
                d.content_type = s.content_type;
            }
            if let Some(l) = update.label {
                ov.common.title = keyring_label(&l);
            }
            ov.common.updated_at = update
                .modified
                .map_or_else(now_ms, |t| t.saturating_mul(1000));
            ov.common.updated_by = Some(c.device_state().device_id);
            let item_err =
                |e: pvault_core::client::Error| StoreError::Failed(format!("item: {}", e.code()));
            match own {
                None => (
                    (v, item),
                    ItemEdit::update(base, &ov, &det).map_err(item_err)?,
                    ov,
                ),
                Some(own) => {
                    // A fresh item: no folder, tags or flags of the shared vault come along.
                    let mut common = CommonOverview::new(ov.common.title.clone(), now_ms());
                    common.created_at = ov.common.created_at;
                    common.updated_at = ov.common.updated_at;
                    common.updated_by = ov.common.updated_by;
                    let ov = Overview::new(common, ov.body);
                    let det = Details::new(CommonDetails::default(), det.body);
                    let edit = ItemEdit::new_item(own, &ov, &det).map_err(item_err)?;
                    ((own, edit.item_id), edit, ov)
                }
            }
        };
        let (tv, tid) = target;
        vault.commit(tv, tid, vec![edit]).await.map_err(store_err)?;
        if own.is_some() {
            tracing::info!(
                "keyring: an app changed a shared item; the change went to this device's own vault (D73)"
            );
        }
        meta(&tid, &ov).ok_or(StoreError::NotFound)
    }

    async fn delete(&self, id: &ItemId) -> Result<(), StoreError> {
        let item = core_id(id)?;
        let _turn = keyring_vaults::write_turn().await;
        let vault = self.vault()?;
        {
            let c = vault.client().await;
            let l = keyring_vaults::layout(&c).ok_or(StoreError::NotFound)?;
            let e = keyring_vaults::find_exposed(&c, &l, &item).ok_or(StoreError::NotFound)?;
            if e.shared {
                return Err(StoreError::NotSupported(
                    "a shared keyring item can't be deleted by an app",
                ));
            }
        }
        vault
            .trash_item(&item.to_b64url(), true)
            .await
            .map_err(store_err)
    }

    async fn is_shared(&self, id: &ItemId) -> bool {
        let (Ok(item), Some(vault)) = (core_id(id), self.daemon.vault()) else {
            return false;
        };
        let c = vault.client().await;
        keyring_vaults::layout(&c)
            .and_then(|l| keyring_vaults::find_exposed(&c, &l, &item))
            .is_some_and(|e| e.shared)
    }

    async fn list_own(&self) -> Result<Vec<ItemMeta>, StoreError> {
        let vault = self.vault()?;
        let c = vault.client().await;
        exposed_metas(&c, true)
    }

    /// One round (the service asks again after [`SsAnswer::TimedOut`]). Only a round that ran
    /// out of time without any answer is `TimedOut`: the touch wait (`ceremony`'s deadline or the
    /// key's own CTAP timeout) or an unanswered PIN prompt. A Deny/Cancel, a wrong PIN, a lock or
    /// any other error ends the request (one PIN try per round, and a wrong PIN ends it, so a
    /// request never costs more than one wrong PIN).
    async fn approve(&self, request: SsApproval) -> SsAnswer {
        let Some(vault) = self.daemon.vault() else {
            return SsAnswer::Refused;
        };
        let scope = self.approval_scope(&request.caller);
        let kind = PromptKind::ApproveSecretAccess {
            app: secret_access_app(&request),
            item_title: secret_access_text_scoped(&request, &scope),
        };
        // D62: requests of the same app that join while the prompt is open change it in place.
        let live = request.live.clone().map(|l| {
            let app = secret_access_app(&request);
            let base = request.clone();
            let scope = scope.clone();
            let changes = l.changes();
            let shown = l.clone();
            let touched = l.clone();
            LivePrompt {
                changes,
                render: Box::new(move || {
                    let (rev, parts) = l.current();
                    let now = SsApproval {
                        parts,
                        ..base.clone()
                    };
                    let kind = PromptKind::ApproveSecretAccess {
                        app: app.clone(),
                        item_title: secret_access_text_scoped(&now, &scope),
                    };
                    (rev, kind)
                }),
                shown: Box::new(move |rev| shown.shown(rev)),
                touched: Box::new(move |at| touched.touched(at)),
            }
        });
        // The caller's pid is shown in the prompt (a hint only: same-uid code can pose as any app,
        // TM-R40).
        let pid = request.caller.pid.and_then(|p| i32::try_from(p).ok());
        match as_approval(pid, gated_approve_live(&self.daemon, &vault, kind, live)).await {
            Ok(()) => SsAnswer::Approved,
            Err(e) => {
                tracing::info!(code = ?e.code, "secret service: approval not given");
                if e.code == ErrorCode::Timeout {
                    SsAnswer::TimedOut
                } else {
                    SsAnswer::Refused
                }
            }
        }
    }

    /// The idle-lock time (D22, 15 min by default): an approval never waits longer than the vault
    /// would stay unlocked without activity.
    fn approval_wait_limit(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.daemon.policy().idle_ms())
    }

    /// D61: the unlock prompt in the daemon's prompt window; the unlock nudge (window +
    /// notification) when that window can't open.
    fn caller_waiting(&self, caller: &crate::secret_service::CallerInfo, wants: &str) {
        self.lock.unlock_needed(
            &self.daemon,
            nudge::secret_service_app(caller),
            wants,
            caller.weak_because.map(str::to_owned),
        );
    }

    fn write_failed(&self, caller: &CallerInfo, write: FailedWrite, label: &str) {
        let status = crate::tray::TraySource::status(&*self.daemon);
        let line = write_failed_line(&nudge::secret_service_app(caller), write, label, &status);
        self.lock.say("Password Vault keyring", line);
    }

    fn remembered(&self, caller: &CallerInfo, access: Access, id: &ItemId) -> bool {
        let Ok(who) = caller.remember_identity() else {
            return false;
        };
        self.daemon
            .keyring_keep()
            .allows(&who, access, id.as_str(), now_ms())
    }

    fn remember(&self, caller: &CallerInfo, access: Access, ids: &[ItemId]) {
        let Ok(who) = caller.remember_identity() else {
            return;
        };
        let ids: Vec<String> = ids.iter().map(|i| i.as_str().to_owned()).collect();
        let keep = self.daemon.keyring_keep();
        if let Some(bytes) = keep.remember(&who, access, &ids, now_ms()) {
            self.daemon.backend().save_keyring_apps(&bytes);
        }
        // Something new was remembered: record the new generation in the vault (D63 rollback).
        if keep.anchor_due().is_some() {
            self.daemon.refresh_keyring();
        }
    }
}

/// How often a read is done again after the lock wiped the vault under it (a lock and an unlock
/// racing every read is not worth waiting for: `Locked`).
const MAX_REREADS: usize = 4;

/// The default end of an approval prompt's text.
const DEFAULT_SCOPE: &str = "for the asking connections only, until they close or the vault locks";

/// Most item labels named in one prompt.
const MAX_LABELS: usize = 8;

/// "Who asks" for a Secret Service prompt: the cleaned display name, the exe path, and why the
/// identity is weak if it is. A hint only: same-uid code can pose as any app (TM-R40).
pub fn secret_access_app(r: &SsApproval) -> String {
    let mut s = r.caller.display_name();
    if let Some(why) = r.caller.weak_because {
        s.push_str(&format!(" (unverified: {why})"));
    }
    s
}

/// What a Secret Service approval covers, as one line: each access kind with its items (labels
/// cleaned and quoted; at most `MAX_LABELS` in all, then "+N more"), and that it is for the
/// asking connections only (P3B-4, P3B-5). D62: a batch lists every request of the app, e.g.
/// "read 3 items: “A”, “B”, “C”; create “D”".
pub fn secret_access_text(r: &SsApproval) -> String {
    secret_access_text_scoped(r, DEFAULT_SCOPE)
}

/// [`secret_access_text`] with another end: how long the yes lasts (D63: whether the app is
/// remembered).
pub fn secret_access_text_scoped(r: &SsApproval, scope: &str) -> String {
    use crate::secret_service::{Access, ApprovalPart};
    use crate::ssh_agent::text::clean;

    let single;
    let parts: &[ApprovalPart] = if r.parts.is_empty() {
        single = [ApprovalPart {
            access: r.access,
            items: r.items.clone(),
            whole_keyring: r.whole_keyring,
        }];
        &single
    } else {
        &r.parts
    };
    let mut budget = MAX_LABELS;
    let mut out: Vec<String> = Vec::with_capacity(parts.len());
    for p in parts {
        let what = match p.whole_keyring {
            Some(n) => format!("every item in the keyring ({n} items)"),
            None => {
                let shown = p.items.len().min(budget);
                budget -= shown;
                let mut v: Vec<String> = p.items[..shown]
                    .iter()
                    .map(|l| format!("\u{201c}{}\u{201d}", clean(l, 80)))
                    .collect();
                if p.items.len() > shown {
                    v.push(format!("+{} more", p.items.len() - shown));
                }
                match p.items.len() {
                    0 => "an item".to_owned(),
                    1 => v.join(", "),
                    n => format!("{n} items: {}", v.join(", ")),
                }
            }
        };
        let verb = match p.access {
            Access::Read => "read",
            Access::Write => "replace the secret of",
            Access::Create => "create",
            Access::Delete => "delete",
        };
        let after = match p.access {
            Access::Create => " (it may then change only what it created)",
            _ => "",
        };
        out.push(format!("{verb} {what}{after}"));
    }
    format!("{}; {scope}", out.join("; "))
}

// --- ssh-agent ----------------------------------------------------------------------------------

/// [`SshKeySource`] and [`Approver`] over the `ssh_key` items of every vault.
pub struct SshBridge<T: DaemonTransport> {
    daemon: Arc<D<T>>,
    lock: LockWatch,
}

impl<T: DaemonTransport> SshBridge<T> {
    /// A bridge over `daemon`.
    pub fn new(daemon: Arc<D<T>>, lock: LockWatch) -> Self {
        Self { daemon, lock }
    }
}

impl<T: DaemonTransport> SshKeySource for SshBridge<T> {
    fn lock_state(&self) -> watch::Receiver<LockState> {
        self.lock.ssh.subscribe()
    }

    fn caller_waiting(&self, client: &crate::ssh_agent::ClientInfo, wants: &str) {
        self.lock
            .unlock_needed(&self.daemon, nudge::ssh_app(client), wants, None);
    }

    fn refused(&self, client: &crate::ssh_agent::ClientInfo, key: Option<&str>, why: &'static str) {
        let line = match key {
            Some(key) => format!("The key '{}' can't be used: {why}.", nudge::plain(key)),
            None => match nudge::ssh_app(client).as_str() {
                "" => format!("A sign-in was refused: {why}."),
                app => format!("A sign-in by {app} was refused: {why}."),
            },
        };
        self.lock.say("ssh keys in Password Vault", line);
    }

    async fn list_keys(&self) -> Result<Vec<SshKeyInfo>, SourceError> {
        let vault = self.daemon.vault().ok_or(SourceError::Locked)?;
        // Install-policy options 37 and 13 (live, IP-4): no keys when the ssh-agent is off; every
        // use confirmed when "per session" is forbidden.
        let live = self.daemon.backend().live_policy(Some(&vault));
        if !live.ssh_agent {
            return Ok(Vec::new());
        }
        let each_use = live.ssh_session_confirm == pvault_core::policy::Permit::Forbid;
        let c = vault.client().await;
        let mut out = Vec::new();
        for v in c.vault_ids() {
            let ovs = c
                .overviews(&v)
                .map_err(|e| SourceError::Failed(e.code().into()))?;
            for (id, ov) in ovs {
                if ov.common.trashed_at.is_some() {
                    continue;
                }
                if let OverviewBody::SshKey(mut k) = ov.body {
                    if each_use {
                        k.agent.confirm = pvault_core::model::ConfirmMode::EachUse;
                    }
                    out.push(SshKeyInfo {
                        id: SshKeyId { vault: v, item: id },
                        name: ov.common.title,
                        overview: k,
                    });
                }
            }
        }
        Ok(out)
    }

    async fn private_key(
        &self,
        id: &SshKeyId,
    ) -> Result<pvault_core::model::SshKeyDetails, SourceError> {
        let vault = self.daemon.vault().ok_or(SourceError::Locked)?;
        let c = vault.client().await;
        let (_, mut det) = c
            .item(&id.vault, &id.item)
            .map_err(|_| SourceError::NotFound)?;
        match std::mem::replace(&mut det.body, DetailsBody::Folder) {
            DetailsBody::SshKey(d) => Ok(d),
            _ => Err(SourceError::NotFound),
        }
    }
}

impl<T: DaemonTransport> Approver for SshBridge<T> {
    async fn approve(&self, request: SshApproval) -> Decision {
        let Some(vault) = self.daemon.vault() else {
            return Decision::Deny;
        };
        let pid = request.client.pid;
        let client = request.client.clone();
        match as_approval(
            pid,
            gated_approve(&self.daemon, &vault, request.prompt_kind()),
        )
        .await
        {
            Ok(()) => Decision::Approve,
            Err(e) => {
                tracing::info!(code = ?e.code, "ssh-agent: approval not given");
                // `Cancelled` is the owner saying no.
                if e.code != ErrorCode::Cancelled {
                    let why = "it wasn't approved with the security key";
                    self.refused(&client, None, why);
                }
                Decision::Deny
            }
        }
    }
}

// --- starting the modules -------------------------------------------------------------------------

/// Starts the Secret Service on `conn` (the session bus) over [`KeyringBridge`] and installs the
/// [`Request::KeyringImport`](pvault_native::ipc::Request::KeyringImport) handler. If another
/// process owns `org.freedesktop.secrets` (gnome-keyring before the switch), the daemon runs on
/// without it and says so in its status; the import still works then (it reads from that owner).
/// Keep the returned service alive as long as the daemon runs.
pub async fn start_secret_service<T: DaemonTransport>(
    daemon: &Arc<D<T>>,
    lock: &LockWatch,
    conn: zbus::Connection,
    index_path: Option<std::path::PathBuf>,
) -> Option<crate::secret_service::SecretService> {
    use pvault_native::ipc::ModuleStatus;

    use crate::secret_service::{Config, SecretService, StartError};

    let store = Arc::new(KeyringBridge::new(daemon.clone(), lock.clone()));
    // D63: the Keyring snapshot is rebuilt after each unlock and change.
    let refresh_daemon = Arc::downgrade(daemon);
    daemon.set_keyring_refresh(Arc::new(move || {
        let Some(d) = refresh_daemon.upgrade() else {
            return;
        };
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move { refresh_keep(&d).await });
        }
    }));
    let hook_store = store.clone();
    let hook_conn = conn.clone();
    // Weak: the hook lives in the daemon.
    let hook_daemon = Arc::downgrade(daemon);
    daemon.set_keyring_import(Arc::new(move |dry_run| {
        let store = hook_store.clone();
        let conn = hook_conn.clone();
        let daemon = hook_daemon.clone();
        Box::pin(async move {
            let daemon = daemon
                .upgrade()
                .ok_or_else(|| IpcError::new(ErrorCode::Internal, "daemon gone"))?;
            keyring_import(&daemon, &conn, &*store, dry_run).await
        })
    }));
    // D73: the claim and moves between Keyring vaults (owner checked by the daemon).
    let admin_daemon = Arc::downgrade(daemon);
    daemon.set_keyring_admin(Arc::new(move |request| {
        let daemon = admin_daemon.clone();
        Box::pin(async move {
            let daemon = daemon
                .upgrade()
                .ok_or_else(|| IpcError::new(ErrorCode::Internal, "daemon gone"))?;
            keyring_admin(&daemon, request).await
        })
    }));
    let config = Config {
        index_path,
        ..Config::default()
    };
    match SecretService::start(&conn, store, config).await {
        Ok(ss) => {
            // D63: forgetting an app drops its live grants too.
            daemon.keyring_keep().set_on_forget(ss.app_revoker());
            daemon.set_secret_service_status(ModuleStatus::Running);
            Some(ss)
        }
        Err(e @ StartError::NameTaken { .. }) => {
            tracing::warn!(error = %e, "secret service not started");
            daemon.set_secret_service_status(ModuleStatus::Unavailable(e.to_string()));
            None
        }
        Err(e) => {
            tracing::error!(error = %e, "secret service failed to start");
            daemon.set_secret_service_status(ModuleStatus::Unavailable(e.to_string()));
            None
        }
    }
}

/// `Request::KeyringImport` (P3B-18): the source must be gnome-keyring-daemon (by its exe, a hint),
/// the import talks to that one connection only, and a real import needs a YubiKey touch whose
/// prompt names the source. Items already in the vault are never overwritten.
async fn keyring_import<T: DaemonTransport>(
    daemon: &Arc<D<T>>,
    conn: &zbus::Connection,
    store: &KeyringBridge<T>,
    dry_run: bool,
) -> Result<pvault_native::ipc::Reply, IpcError> {
    use crate::secret_service::keyring_import::{
        ImportError as E, ImportOptions, identify_source, import_from_bus,
    };

    let to_ipc = |e: E| {
        let code = match e {
            E::VaultLocked => ErrorCode::Locked,
            E::NoSource | E::SourceIsUs => ErrorCode::NotFound,
            E::NotGnomeKeyring(_) => ErrorCode::BadRequest,
            // Not exit 8 (= conflicts) in the CLI: a plain failure with the message.
            E::Store(StoreError::Unclaimed) => ErrorCode::BadRequest,
            E::Bus(_) | E::Store(_) => ErrorCode::Internal,
        };
        IpcError::new(code, e.to_string())
    };
    let defaults = ImportOptions::default();
    let source = identify_source(conn, &defaults.source)
        .await
        .map_err(to_ipc)?;
    if !source.is_gnome_keyring {
        return Err(to_ipc(E::NotGnomeKeyring(source.describe())));
    }
    if !dry_run {
        let vault = daemon.vault().ok_or_else(|| to_ipc(E::VaultLocked))?;
        // D73 (§19.4): checked before the touch; the import would fail on its first item.
        let unclaimed = {
            let c = vault.client().await;
            keyring_vaults::layout(&c).is_some_and(|l| l.own.is_none() && !l.legacy.is_empty())
        };
        if unclaimed {
            return Err(to_ipc(E::Store(StoreError::Unclaimed)));
        }
        let kind = PromptKind::TouchSecurityKey {
            purpose: format!(
                "import every gnome-keyring item into this device's own Keyring vault, read from \
                 {} (the process is a hint only; items already in the vault are not overwritten)",
                source.describe()
            ),
            several_keys: false,
        };
        gated_approve(daemon, &vault, kind).await?;
    }
    let opts = ImportOptions {
        dry_run,
        source: source.unique_name,
        ..defaults
    };
    import_from_bus(conn, store, &opts)
        .await
        .map(pvault_native::ipc::Reply::KeyringImport)
        .map_err(to_ipc)
}

/// D73 `Request::KeyringClaim` / `Request::KeyringMove` (data-model §19.4, §19.5). The daemon has
/// checked the owner connection; a real claim or a move asks for a touch here.
async fn keyring_admin<T: DaemonTransport>(
    daemon: &Arc<D<T>>,
    request: pvault_native::ipc::Request,
) -> Result<pvault_native::ipc::Reply, IpcError> {
    use pvault_native::ipc::Request;
    let vault = daemon
        .vault()
        .ok_or_else(|| IpcError::new(ErrorCode::Locked, "the vault is locked"))?;
    match request {
        Request::KeyringClaim { dry_run } => keyring_claim(daemon, &vault, dry_run).await,
        Request::KeyringMove { item, to } => keyring_move(daemon, &vault, &item, &to).await,
        _ => Err(IpcError::new(
            ErrorCode::BadRequest,
            "not a keyring request",
        )),
    }
}

fn ipc_core(e: pvault_core::client::Error) -> IpcError {
    IpcError::new(ErrorCode::Internal, format!("vault: {}", e.code()))
}

/// Device names by id (hex), for "written by"; empty when the server can't be asked.
async fn device_names<T: DaemonTransport>(
    vault: &Arc<Vault<T>>,
) -> std::collections::HashMap<pvault_core::encoding::DeviceId, (String, bool)> {
    let c = vault.client().await;
    match c.devices().await {
        Ok(ds) => ds
            .into_iter()
            .map(|d| (d.device_id, (d.name, d.revoked_at.is_some())))
            .collect(),
        Err(e) => {
            tracing::debug!(error = e.code(), "keyring: device list not available");
            std::collections::HashMap::new()
        }
    }
}

async fn keyring_claim<T: DaemonTransport>(
    daemon: &Arc<D<T>>,
    vault: &Arc<Vault<T>>,
    dry_run: bool,
) -> Result<pvault_native::ipc::Reply, IpcError> {
    use pvault_native::ipc::{KeyringClaimItem, KeyringClaimReport, Reply, text::clean};
    let names = device_names(vault).await;
    let (legacy, mut report) = {
        let c = vault.client().await;
        let l = keyring_vaults::layout(&c)
            .ok_or_else(|| IpcError::new(ErrorCode::Internal, "the vaults can't be read"))?;
        let Some(legacy) = l.legacy.first().copied() else {
            return Err(IpcError::new(
                ErrorCode::NotFound,
                "there is no unclaimed Keyring vault (nothing to claim)",
            ));
        };
        if l.own.is_some() {
            return Err(IpcError::new(
                ErrorCode::Conflict,
                "this device already has its own Keyring vault; the old one can't be claimed here",
            ));
        }
        let mut items = Vec::new();
        for (id, ov) in c.overviews(&legacy).map_err(ipc_core)? {
            if !matches!(ov.body, OverviewBody::KeyringSecret(_)) || ov.common.trashed_at.is_some()
            {
                continue;
            }
            let written_by = ov.common.updated_by.map(|d| {
                names
                    .get(&d)
                    .map_or_else(|| hex::encode(d.as_bytes()), |(n, _)| clean(n))
            });
            items.push(KeyringClaimItem {
                id: id.to_b64url(),
                label: clean(&ov.common.title),
                created_ms: ov.common.created_at,
                modified_ms: ov.common.updated_at,
                written_by,
            });
        }
        items.sort_by(|a, b| a.label.cmp(&b.label));
        let vault_name = clean(&c.vault_name(&legacy).map_err(ipc_core)?.unwrap_or_default());
        (
            legacy,
            KeyringClaimReport {
                dry_run,
                claimed: false,
                vault_id: legacy.to_b64url(),
                vault_name,
                device_name: clean(&c.device_state().device_name),
                items,
            },
        )
    };
    if dry_run {
        return Ok(Reply::KeyringClaim(report));
    }
    let kind = PromptKind::TouchSecurityKey {
        purpose: format!(
            "claim the old Keyring vault ({} items) as this device's own ({}): apps here will be \
             served its items, and no other device's",
            report.items.len(),
            report.device_name
        ),
        several_keys: false,
    };
    gated_approve(daemon, vault, kind).await?;
    {
        let _turn = keyring_vaults::write_turn().await;
        let mut c = vault.client().await;
        if let Err(e) = c.claim_keyring_vault(legacy).await {
            return Err(vault.note_error(&c, &e).await);
        }
        vault.save(&c)?;
        vault.changed(&c);
        report.vault_name = clean(&c.vault_name(&legacy).map_err(ipc_core)?.unwrap_or_default());
    }
    tracing::info!(
        items = report.items.len(),
        "keyring: claimed the old Keyring vault for this device (D73)"
    );
    report.claimed = true;
    refresh_keep(daemon).await;
    Ok(Reply::KeyringClaim(report))
}

async fn keyring_move<T: DaemonTransport>(
    daemon: &Arc<D<T>>,
    vault: &Arc<Vault<T>>,
    item: &str,
    to: &str,
) -> Result<pvault_native::ipc::Reply, IpcError> {
    use pvault_native::ipc::Reply;
    let bad = |m: &str| IpcError::new(ErrorCode::BadRequest, m.to_owned());
    let not_found = |m: &str| IpcError::new(ErrorCode::NotFound, m.to_owned());
    let item_id = CoreItemId::from_b64url(item).map_err(|_| bad("bad item id"))?;
    // Where the item is: a keyring item in any Keyring vault (not a daemon record).
    let (src, label) = {
        let c = vault.client().await;
        let l = keyring_vaults::layout(&c).ok_or_else(|| not_found("the vaults can't be read"))?;
        l.all
            .iter()
            .find_map(|(v, _)| {
                c.overviews(v).ok()?.into_iter().find_map(|(id, ov)| {
                    (id == item_id
                        && matches!(ov.body, OverviewBody::KeyringSecret(_))
                        && ov.common.trashed_at.is_none())
                    .then_some((*v, ov.common.title))
                })
            })
            .ok_or_else(|| not_found("no such keyring item"))?
    };
    // The target, resolved before the touch but created (own, shared) only after it, so a denied
    // move leaves nothing behind (review 2026-11-24).
    enum Target {
        Own(Option<VaultId>),
        Shared(Option<VaultId>),
        Device(VaultId),
    }
    let target = {
        let c = vault.client().await;
        let l = keyring_vaults::layout(&c).ok_or_else(|| not_found("the vaults can't be read"))?;
        match to {
            "own" => {
                if l.own.is_none() && !l.legacy.is_empty() {
                    return Err(crate::backend::quick_anchor::own_err(
                        keyring_vaults::OwnError::Unclaimed,
                    ));
                }
                Target::Own(l.own)
            }
            "shared" => Target::Shared(l.shared),
            device => {
                drop(c);
                let d = resolve_device(vault, &l, device).await?;
                Target::Device(
                    l.device_vault(&d)
                        .ok_or_else(|| not_found("that device has no Keyring vault yet"))?,
                )
            }
        }
    };
    let (known, target_name) = match &target {
        Target::Own(v) => (*v, "this device's own Keyring vault"),
        Target::Shared(v) => (*v, "the shared Keyring vault"),
        Target::Device(v) => (Some(*v), "another device's Keyring vault"),
    };
    if known == Some(src) {
        return Err(bad("the item is already in that vault"));
    }
    let kind = PromptKind::TouchSecurityKey {
        purpose: format!(
            "move the keyring item “{}” to {target_name}",
            pvault_native::ipc::text::clean(&label)
        ),
        several_keys: false,
    };
    gated_approve(daemon, vault, kind).await?;
    // One turn from here to the trash: two moves at once can't make two shared vaults or copies.
    let _turn = keyring_vaults::write_turn().await;
    let target = match target {
        Target::Own(_) => keyring_vaults::ensure_own(vault)
            .await
            .map_err(crate::backend::quick_anchor::own_err)?,
        Target::Shared(_) => keyring_vaults::ensure_shared(vault)
            .await
            .map_err(crate::backend::quick_anchor::own_err)?,
        Target::Device(v) => v,
    };
    if target == src {
        return Err(bad("the item is already in that vault"));
    }
    // Copy, then trash the source (restorable from the trash).
    let (edit, new_id, vault_name) = {
        let c = vault.client().await;
        let (ov, det) = c
            .item(&src, &item_id)
            .map_err(|_| not_found("no such keyring item"))?;
        if ov.common.trashed_at.is_some() {
            return Err(not_found("no such keyring item"));
        }
        let (OverviewBody::KeyringSecret(_), DetailsBody::KeyringSecret(_)) = (&ov.body, &det.body)
        else {
            return Err(not_found("no such keyring item"));
        };
        let mut common = CommonOverview::new(ov.common.title.clone(), now_ms());
        common.created_at = ov.common.created_at;
        common.updated_at = ov.common.updated_at;
        common.updated_by = Some(c.device_state().device_id);
        let new_ov = Overview::new(common, ov.body.clone());
        let new_det = Details::new(CommonDetails::default(), det.body);
        let edit = ItemEdit::new_item(target, &new_ov, &new_det).map_err(ipc_core)?;
        let id = edit.item_id;
        let name = pvault_native::ipc::text::clean(
            &c.vault_name(&target).map_err(ipc_core)?.unwrap_or_default(),
        );
        (edit, id, name)
    };
    vault.commit(target, new_id, vec![edit]).await?;
    // The copy exists now: a failed trash is reported, not an error (a retry would copy again).
    let source_kept = match vault.trash_item(&item_id.to_b64url(), true).await {
        Ok(()) => false,
        Err(e) => {
            tracing::warn!(error = %e.message, "keyring: moved, but the old copy wasn't trashed");
            true
        }
    };
    tracing::info!("keyring: moved an item between Keyring vaults (D73)");
    refresh_keep(daemon).await;
    Ok(Reply::KeyringMoved {
        item: new_id.to_b64url(),
        vault: target.to_b64url(),
        vault_name,
        source_kept,
    })
}

/// `KeyringMove`'s `<device>`: a device by its exact name (as listed or cleaned for display),
/// b64url id or hex id. Ids are also matched against the Keyring vaults' device ids, so a known
/// vault is found without the server's device list.
async fn resolve_device<T: DaemonTransport>(
    vault: &Arc<Vault<T>>,
    l: &pvault_core::client::KeyringLayout,
    wanted: &str,
) -> Result<pvault_core::encoding::DeviceId, IpcError> {
    use pvault_core::client::KeyringRole;
    let wanted = wanted.trim();
    let id_match = |id: &pvault_core::encoding::DeviceId| {
        id.to_b64url() == wanted || hex::encode(id.as_bytes()) == wanted.to_ascii_lowercase()
    };
    let mut found: Vec<_> = l
        .all
        .iter()
        .filter_map(|(_, r)| match r {
            KeyringRole::Device(d) if id_match(d) => Some(*d),
            _ => None,
        })
        .collect();
    if found.is_empty() {
        let names = device_names(vault).await;
        found = names
            .iter()
            .filter(|(id, (name, _))| {
                name == wanted || pvault_native::ipc::text::clean(name) == wanted || id_match(id)
            })
            .map(|(id, _)| *id)
            .collect();
    }
    found.sort();
    found.dedup();
    match found.as_slice() {
        [d] => Ok(*d),
        [] => Err(IpcError::new(
            ErrorCode::NotFound,
            "no device with that name or id (`own` and `shared` are the targets of those names)",
        )),
        _ => Err(IpcError::new(
            ErrorCode::BadRequest,
            "several devices have that name; use the device id",
        )),
    }
}

/// The agent type the daemon runs.
pub type DaemonAgent<T> = crate::ssh_agent::Agent<SshBridge<T>, SshBridge<T>>;

/// Starts the ssh-agent on `socket` (bound after the IPC socket) until `shutdown`. Returns the
/// agent (tests look at its cache).
pub fn start_ssh_agent<T: DaemonTransport>(
    daemon: &Arc<D<T>>,
    lock: &LockWatch,
    mut socket: crate::ssh_agent::AgentSocket,
    config: crate::ssh_agent::AgentConfig,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Arc<DaemonAgent<T>> {
    use pvault_native::ipc::ModuleStatus;

    let agent = crate::ssh_agent::Agent::new(
        SshBridge::new(daemon.clone(), lock.clone()),
        SshBridge::new(daemon.clone(), lock.clone()),
        config,
    );
    tokio::spawn(agent.clone().watch_locks());
    let a = agent.clone();
    let d = daemon.clone();
    d.set_ssh_agent_status(ModuleStatus::Running);
    tokio::spawn(async move {
        if let Err(e) = socket.serve(a, shutdown).await {
            tracing::error!(error = %e, "ssh-agent stopped");
            d.set_ssh_agent_status(ModuleStatus::Unavailable(e.to_string()));
        }
    });
    agent
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_service::{Access, ApprovalPart, CallerInfo};

    fn request(parts: Vec<ApprovalPart>) -> SsApproval {
        SsApproval {
            caller: Arc::new(CallerInfo::unknown(":1.7", Some(1000), Some(42))),
            access: parts[0].access,
            items: parts[0].items.clone(),
            whole_keyring: parts[0].whole_keyring,
            parts,
            live: None,
        }
    }

    fn part(access: Access, items: &[&str]) -> ApprovalPart {
        ApprovalPart {
            access,
            items: items.iter().map(|s| (*s).to_owned()).collect(),
            whole_keyring: None,
        }
    }

    #[test]
    fn a_failed_keyring_write_says_what_for_whom_and_why() {
        let mut s = pvault_native::ipc::SessionStatus {
            state: SessionState::Unlocked,
            ..Default::default()
        };
        let line = |w, label, s: &_| write_failed_line("mail-client", w, label, s);
        s.sync = Some(pvault_native::ipc::SyncStatus {
            last_ok_ms: None,
            failing_since_ms: Some(1),
            reason: Some(SyncProblem::Unreachable),
            ..Default::default()
        });
        assert_eq!(
            line(FailedWrite::Save, "IMAP", &s),
            "Couldn't save 'IMAP' for mail-client: the server can't be reached. Try again when it \
             is back."
        );
        s.sync = None;
        assert_eq!(
            line(FailedWrite::Delete, "", &s),
            "Couldn't delete a secret for mail-client: the server didn't take it. Try again."
        );
        s.state = SessionState::Locked;
        assert!(
            line(FailedWrite::Save, "IMAP", &s)
                .ends_with("the vault was locked. Unlock it and try again.")
        );
    }

    #[test]
    fn a_batch_is_summed_up_in_one_line() {
        let t = secret_access_text(&request(vec![part(Access::Read, &["Alpha"])]));
        assert!(t.starts_with("read \u{201c}Alpha\u{201d}; "), "{t}");
        let t = secret_access_text(&request(vec![
            part(Access::Read, &["A", "B", "C"]),
            part(Access::Create, &["D"]),
        ]));
        assert!(
            t.starts_with(
                "read 3 items: \u{201c}A\u{201d}, \u{201c}B\u{201d}, \u{201c}C\u{201d}; create \
                 \u{201c}D\u{201d} (it may then change only what it created); "
            ),
            "{t}"
        );
        // At most MAX_LABELS labels in all, then "+N more".
        let many: Vec<String> = (0..12).map(|i| format!("L{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let t = secret_access_text(&request(vec![
            part(Access::Read, &many[..6]),
            part(Access::Delete, &many[6..]),
        ]));
        assert!(t.contains("read 6 items: "), "{t}");
        assert!(
            t.contains("delete 6 items: \u{201c}L6\u{201d}, \u{201c}L7\u{201d}, +4 more"),
            "{t}"
        );
    }
}
