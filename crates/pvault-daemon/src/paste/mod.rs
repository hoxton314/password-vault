//! D72 Paste on Linux: the daemon side (`docs/spec/paste.md` §3, §5–§9, `docs/linux-paste.md`).
//!
//! The daemon owns everything paste on this computer: the socket, the decrypted list, notifications,
//! auto-copy, clipboard sync, and every server call for the CLI, the window, the tray panel, the
//! picker and the paired extension. All crypto, records, matching and list rules are the core's
//! (`pvault_core::client` paste API); this module only drives them.
//!
//! - **While unlocked** ([`PasteService`]'s supervisor, started at each unlock, dropped at the lock
//!   with everything it holds): the paste root is verified (or created), the list is fetched once
//!   (**catch-up**: what arrived while locked shows in the list, never as a notification and never
//!   auto-copied), then the socket ([`socket`]) keeps the list current. A `paste` nudge with a higher
//!   `seq` lists (**live**) and opens what isn't held yet (one-time pastes only by a Take or auto-copy);
//!   a `vault` nudge runs the normal sync, debounced 2 s.
//! - **RAM only** (D3, crypto §23.8): the core keeps the opened pastes; this module keeps the last
//!   list, the device names, clipboard sync's loop guard and the last copy's fingerprint. A lock drops
//!   all of it, closes the paste notifications and clears a Secret copy still on the clipboard.
//! - **Notifications** ([`notify`], opt-in) and **auto-copy** (opt-in): live arrivals only, by the
//!   core's liveness rule (`view::live_only`: through a nudge, not seen before in this unlock,
//!   sender-bound creation time inside this unlock and 120 s; D105 (b)), then `view::notified`
//!   and `view::auto_copy_pick`.
//! - **Clipboard sync** (`sync`, opt-in): `wl-paste --watch` only while unlocked and while the
//!   setting is on and not paused; what the clipboard held at the start is never sent.
//! - **Rollback alert** (crypto §23.5 check 6): a paste root below this device's HWM raises the
//!   daemon's chain alert (`Vault::note_error`, as a manifest rollback) **without locking**; pastes
//!   stay off ([`PasteServiceState::RollbackDetected`]) until a reset or the next unlock finds a good
//!   root.
//! - **Needs reset**: a root sealed to an older user key (a rotation that couldn't re-grant it,
//!   api §18.3) shows as [`PasteServiceState::NeedsReset`] in the status, with one notification per
//!   unlock; [`Request::PasteReset`] (owner connection) resets it.
//!
//! Who may do what: see [`crate::daemon`]'s table. In short: a Secret paste's content to a
//! connection that isn't trusted needs the TM-R40 touch; the tray panel's copies follow its gate
//! (factor typed, else the touch) like item copies; turning clipboard sync or auto-copy on needs the
//! owner connection or the master password again; a reset is the owner's.

pub mod clip;
pub mod notify;
pub mod preview;
mod settings;
pub mod socket;
mod sync;
mod view;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use pvault_core::client::{DraftContent, Error as ClientError, PasteDraft, PasteList, PasteState};
use pvault_core::encoding::{DeviceId, VaultId};
use pvault_core::paste::{PasteContent, PasteId, PasteSource, SYNC_SECRET_LIFETIME_MS};
use pvault_core::secret::{SecretBytes, SecretString};
use pvault_native::clipboard::{Fingerprint, PNG_MIME, TEXT_MIME};
use pvault_native::ipc::server::PeerInfo;
use pvault_native::ipc::{
    ClientKind, ErrorCode, Event, IpcError, PasteDraftView, PasteKind, PasteListView,
    PasteSendContent, PasteSentView, PasteServiceState, PasteSettingsChange, PasteSettingsView,
    PasteSummary, PasteSyncStatus, PasteTarget, Reply, Request, SettingChange,
};
use tokio::sync::{Notify, mpsc, watch};
use zeroize::Zeroizing;

use crate::backend::{AnchoredFile, DaemonBackend, DaemonTransport, Vault};
use pvault_native::ipc::server::Handler as _;

use crate::daemon::{Backend as _, Daemon, Release, describe_peer};
use crate::paste_hook::{PasteCaller, PasteFuture, PasteHook};
use clip::{ClipContent, PasteClipboard, ReadWant};
use notify::{Notice, NoticeAction, PasteNotifier, plain};
use settings::Stored;
use socket::{BoxFut, Dialer, SocketHost};
use sync::{ChangeFacts, SyncDecision, SyncGate};

type D<T> = Daemon<DaemonBackend<T>>;

/// Debounce of `vault` nudges (paste.md §3).
pub const VAULT_DEBOUNCE: Duration = Duration::from_secs(2);
/// Longest clipboard-sync pause (`pvault paste sync pause`).
pub const MAX_PAUSE: Duration = Duration::from_secs(24 * 3600);
/// Pastes the tray panel gets (paste.md §8.3: the newest five).
pub const PANEL_PASTES: usize = 5;
/// Longest device name in a notification.
const NAME_MAX: usize = 48;

/// The platform parts of the service (doubles in tests).
pub struct PasteParts {
    /// Opens the paste socket.
    pub dialer: Arc<dyn Dialer>,
    /// The clipboard.
    pub clipboard: Arc<dyn PasteClipboard>,
    /// Notifications.
    pub notifier: Arc<dyn PasteNotifier>,
    /// What the user clicked in a notification (from the notifier).
    pub actions: Option<mpsc::UnboundedReceiver<NoticeAction>>,
}

/// The clipboard's offer after a read, compared with the one read (review L1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recheck {
    /// The same types and hint.
    Same,
    /// The same types; the secret hint appeared.
    HintAppeared,
    /// Other types (or unreadable): the content changed.
    Changed,
}

/// How a list came about (paste.md §3, §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The first list after an unlock: nothing is notified or applied.
    CatchUp,
    /// After a `paste` nudge: notifications and auto-copy, for the arrivals the liveness rule
    /// passes (`view::live_only`).
    Live,
    /// Any other list (a reconnect, the poll, after an own change): the list only (D105 (b)).
    Quiet,
}

/// The last copy the service made (clipboard sync's Secret rule 1, the clear).
struct LastCopy {
    fp: Fingerprint,
    mime: &'static str,
    secret: bool,
}

/// What one unlock holds (dropped at the lock).
struct UnlockRam {
    me: DeviceId,
    known: HashSet<PasteId>,
    list: Option<PasteList>,
    names: HashMap<DeviceId, String>,
    gate: SyncGate,
    last_copy: Option<LastCopy>,
    max_file_bytes: Option<u64>,
    /// The server's paste lifetime cap (`GET /v1/meta`, D90): `None` = not fetched yet,
    /// `Some(None)` = no cap.
    max_lifetime_s: Option<Option<u64>>,
    alerted: bool,
    reset_noticed: bool,
    /// When this unlock's paste service started (wall-clock ms), for the liveness rule (D105 (b)).
    started_ms: u64,
}

#[derive(Default)]
struct Inner {
    state: PasteServiceState,
    live: bool,
    settings: Option<Stored>,
    /// Wall-clock ms until which clipboard sync is paused (RAM only).
    paused_until: Option<u64>,
    unlock: Option<UnlockRam>,
}

/// See the [module docs](self).
pub struct PasteService<T: DaemonTransport> {
    daemon: Weak<D<T>>,
    dialer: Arc<dyn Dialer>,
    clip: Arc<dyn PasteClipboard>,
    notifier: Arc<dyn PasteNotifier>,
    inner: Mutex<Inner>,
    /// One list at a time.
    refresh_turn: tokio::sync::Mutex<()>,
    /// Bumped when clipboard sync's settings or pause change.
    sync_cfg: watch::Sender<u64>,
    /// `vault` nudges.
    vault_nudge: Notify,
    /// [`PasteHook::change_seq`].
    changes: std::sync::atomic::AtomicU64,
    /// The settings file's generation (review M1): the highest this run saw or wrote, the RAM
    /// floor under the vault's record.
    settings_gen: std::sync::atomic::AtomicU64,
    /// One settings change at a time (the master-password prompt can take a while).
    settings_turn: tokio::sync::Mutex<()>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn wall_ms() -> u64 {
    crate::backend::wall_clock_ms()
}

fn bad(m: impl Into<String>) -> IpcError {
    IpcError::new(ErrorCode::BadRequest, m)
}

fn parse_paste(id: &str) -> Result<PasteId, IpcError> {
    PasteId::from_b64url(id).map_err(|_| bad("bad paste id"))
}

/// A core error of a paste call, for IPC. Messages name what failed, never content.
fn paste_err(e: &ClientError) -> IpcError {
    let code = e.code();
    let ec = match code {
        "paste_unknown" | "paste_gone" | "paste_expired" => ErrorCode::NotFound,
        "paste_one_time"
        | "paste_not_text"
        | "paste_not_file"
        | "paste_invalid_lifetime"
        | "paste_file_too_large"
        | "paste_body_too_large"
        | "paste_not_one_time" => ErrorCode::BadRequest,
        c if c.starts_with("paste_root") || c == "grant_malformed" => ErrorCode::Unsupported,
        c if c.starts_with("model_") || c.ends_with("_too_long") => ErrorCode::BadRequest,
        _ => return crate::backend::ipc_error(e),
    };
    IpcError::new(ec, format!("{e} ({code})"))
}

/// A lifetime the server's cap doesn't allow (D90, paste.md §2): the server would refuse it too.
fn capped(cap: Option<u64>) -> IpcError {
    let days = cap.unwrap_or(0) / 86_400;
    bad(format!(
        "this server limits how long a paste may live (at most {days} days, never \"never\"): \
         choose a shorter lifetime"
    ))
}

fn state_message(s: PasteServiceState) -> &'static str {
    match s {
        PasteServiceState::Off | PasteServiceState::Starting => "pastes are starting; try again",
        PasteServiceState::NeedsReset => {
            "pastes need a reset (the account's paste key is sealed to an older key)"
        }
        PasteServiceState::RollbackDetected => {
            "pastes are off: the server served an older paste key than this device saw"
        }
        PasteServiceState::Unavailable => "pastes are unavailable: the server can't be reached",
        _ => "pastes are unavailable",
    }
}

impl<T: DaemonTransport> PasteService<T> {
    /// Installs the service on `daemon` (the hook) and starts its supervisor and the notification
    /// actions' handler.
    pub fn install(daemon: &Arc<D<T>>, mut parts: PasteParts) -> Arc<Self> {
        let svc = Arc::new(Self {
            daemon: Arc::downgrade(daemon),
            dialer: parts.dialer,
            clip: parts.clipboard,
            notifier: parts.notifier,
            inner: Mutex::new(Inner::default()),
            refresh_turn: tokio::sync::Mutex::new(()),
            sync_cfg: watch::channel(0).0,
            vault_nudge: Notify::new(),
            changes: std::sync::atomic::AtomicU64::new(0),
            settings_gen: std::sync::atomic::AtomicU64::new(0),
            settings_turn: tokio::sync::Mutex::new(()),
        });
        daemon.set_paste_hook(svc.clone());
        tokio::spawn(Self::supervise(Arc::downgrade(&svc)));
        if let Some(mut rx) = parts.actions.take() {
            let weak = Arc::downgrade(&svc);
            tokio::spawn(async move {
                while let Some(a) = rx.recv().await {
                    let Some(s) = weak.upgrade() else { return };
                    s.action(a).await;
                }
            });
        }
        svc
    }

    fn daemon(&self) -> Result<Arc<D<T>>, IpcError> {
        self.daemon
            .upgrade()
            .ok_or_else(|| IpcError::new(ErrorCode::Unsupported, "the daemon is stopping"))
    }

    fn vault(&self) -> Result<Arc<Vault<T>>, IpcError> {
        self.daemon()?
            .vault()
            .ok_or_else(|| IpcError::new(ErrorCode::Locked, "the vault is locked"))
    }

    /// The list or the state changed: [`SessionStatus::paste_seq`] moves, in a `StateChanged`
    /// (paste.md §8.1 "PastesChanged").
    ///
    /// [`SessionStatus::paste_seq`]: pvault_native::ipc::SessionStatus::paste_seq
    fn changed(&self) {
        let seq = self
            .changes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        if let Some(d) = self.daemon.upgrade() {
            let _ = d.events_sender().send(Event::StateChanged(d.status()));
            let _ = d.events_sender().send(Event::PastesChanged { seq });
        }
    }

    fn set_state(&self, s: PasteServiceState) {
        let changed = {
            let mut i = lock(&self.inner);
            std::mem::replace(&mut i.state, s) != s
        };
        if changed {
            self.changed();
        }
    }

    fn settings(&self) -> Stored {
        lock(&self.inner).settings.clone().unwrap_or_default()
    }

    fn paused_until(&self) -> Option<u64> {
        lock(&self.inner).paused_until.filter(|t| *t > wall_ms())
    }

    /// Clipboard sync should watch now.
    fn sync_active(&self) -> bool {
        let i = lock(&self.inner);
        i.unlock.is_some()
            && i.settings.as_ref().is_some_and(|s| s.clipboard_sync)
            && i.paused_until.is_none_or(|t| t <= wall_ms())
    }

    /// Review L1: the clipboard's offer again, after its content was read.
    async fn recheck(&self, offer: &clip::ClipOffer) -> Recheck {
        let clip = self.clip.clone();
        match tokio::task::spawn_blocking(move || clip.offer()).await {
            Ok(Ok((types, hint))) => {
                if types != offer.types {
                    Recheck::Changed
                } else if hint && !offer.hint_secret {
                    Recheck::HintAppeared
                } else {
                    Recheck::Same
                }
            }
            // Can't tell: treat it as changed (nothing is sent on a guess).
            _ => Recheck::Changed,
        }
    }

    /// §7.3 rule 1: `bytes` are the daemon's own last copy (a paste it copied, or any copy the
    /// vault made through the tray panel's clipboard module), by fingerprint.
    fn is_own_copy(&self, bytes: &[u8]) -> bool {
        lock(&self.inner)
            .unlock
            .as_ref()
            .and_then(|r| r.last_copy.as_ref())
            .is_some_and(|c| c.fp.matches(bytes))
            || self
                .daemon
                .upgrade()
                .and_then(|d| d.panel_hooks())
                .is_some_and(|h| h.is_own_copy(bytes))
    }

    /// Clipboard sync for the status (the tray menu's Pause / Resume): `None` while locked.
    fn sync_status(&self) -> Option<PasteSyncStatus> {
        let i = lock(&self.inner);
        i.unlock.as_ref()?;
        Some(match i.settings.as_ref() {
            Some(s) if s.clipboard_sync => {
                if i.paused_until.is_some_and(|t| t > wall_ms()) {
                    PasteSyncStatus::Paused
                } else {
                    PasteSyncStatus::On
                }
            }
            _ => PasteSyncStatus::Off,
        })
    }

    /// Tells every client the status changed (no paste change: `paste_seq` stays).
    fn status_changed(&self) {
        if let Some(d) = self.daemon.upgrade() {
            let _ = d.events_sender().send(Event::StateChanged(d.status()));
        }
    }

    fn with_ram<R>(&self, f: impl FnOnce(&mut UnlockRam) -> R) -> Option<R> {
        lock(&self.inner).unlock.as_mut().map(f)
    }

    // --- the unlock's lifetime ------------------------------------------------------------------

    async fn supervise(weak: Weak<Self>) {
        let Some(mut events) = weak
            .upgrade()
            .and_then(|s| s.daemon().ok())
            .map(|d| d.subscribe())
        else {
            return;
        };
        loop {
            let Some(svc) = weak.upgrade() else { return };
            let Ok(d) = svc.daemon() else { return };
            let mut epoch_rx = d.lock_epoch_watch();
            epoch_rx.borrow_and_update();
            let Some(vault) = d.vault() else {
                drop((svc, d));
                match events.recv().await {
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                    _ => continue,
                }
            };
            drop(d);
            tokio::select! {
                biased;
                _ = epoch_rx.changed() => {}
                () = svc.clone().unlocked(vault) => {}
            }
            svc.after_lock();
            // Events of the unlock just ended are stale.
            events = events.resubscribe();
        }
    }

    /// Runs until the lock (the supervisor drops it).
    async fn unlocked(self: Arc<Self>, vault: Arc<Vault<T>>) {
        let me = vault.client().await.device_state().device_id;
        {
            let mut salt = [0u8; 32];
            use pvault_core::rng::SecureRng as _;
            if pvault_core::rng::OsRng.try_fill(&mut salt).is_err() {
                tracing::warn!("paste: no randomness; pastes off for this unlock");
                return std::future::pending().await;
            }
            let mut i = lock(&self.inner);
            i.unlock = Some(UnlockRam {
                me,
                known: HashSet::new(),
                list: None,
                names: HashMap::new(),
                gate: SyncGate::new(salt),
                last_copy: None,
                max_file_bytes: None,
                max_lifetime_s: None,
                alerted: false,
                reset_noticed: false,
                started_ms: wall_ms(),
            });
            i.live = false;
        }
        self.set_state(PasteServiceState::Starting);
        self.load_settings(&vault).await;
        self.refresh(&vault, Mode::CatchUp).await;
        let host: Arc<dyn SocketHost> = Arc::new(Host {
            svc: self.clone(),
            vault: vault.clone(),
        });
        let sock = socket::run(self.dialer.clone(), host);
        tokio::join!(
            sock,
            self.sync_loop(&vault),
            self.vault_sync_loop(),
            self.unavailable_retry(&vault)
        );
    }

    /// The lock: RAM dropped, notifications closed, a Secret copy still on the clipboard cleared.
    fn after_lock(&self) {
        let ram = {
            let mut i = lock(&self.inner);
            i.live = false;
            i.unlock.take()
        };
        self.notifier.close_all();
        if let Some(c) = ram.and_then(|r| r.last_copy).filter(|c| c.secret) {
            let clip = self.clip.clone();
            std::thread::spawn(move || {
                let _ = clip.clear_if(c.mime, &c.fp);
            });
        }
        self.set_state(PasteServiceState::Off);
        self.changed();
    }

    async fn load_settings(&self, vault: &Vault<T>) {
        if lock(&self.inner).settings.is_some() {
            return;
        }
        let floor = self.settings_gen.load(std::sync::atomic::Ordering::SeqCst);
        // Review M1: the file's generation must be at least the vault's record; an older copy, an
        // edited one, or one without a record reads as the defaults (all off).
        let s = match vault
            .load_anchored_file(
                settings::FILE,
                settings::LABEL,
                crate::backend::quick_anchor::Record::PasteSettings,
                floor,
            )
            .await
        {
            AnchoredFile::Current(g, body) => {
                self.settings_gen
                    .fetch_max(g, std::sync::atomic::Ordering::SeqCst);
                Stored::parse(&body)
            }
            AnchoredFile::Missing => Stored::default(),
            AnchoredFile::Rejected => {
                tracing::warn!(
                    "the paste settings file doesn't verify (edited, an older copy, or no record \
                     in the vault): using the defaults, everything off"
                );
                Stored::default()
            }
        };
        lock(&self.inner).settings.get_or_insert(s);
        self.sync_cfg.send_modify(|g| *g += 1);
    }

    // --- the root and the list ------------------------------------------------------------------

    /// Verifies (or creates) the root. `false`: pastes can't work now (the state says why).
    async fn check_root(&self, vault: &Arc<Vault<T>>) -> bool {
        let mut c = vault.client().await;
        match c.ensure_paste_root().await {
            Ok(_) => {
                // The verification raised the paste-root HWM in the device state.
                if let Err(e) = vault.save(&c) {
                    tracing::warn!(error = %e.message, "paste: device state not saved");
                }
                drop(c);
                self.set_state(PasteServiceState::Ready);
                true
            }
            Err(e) if e.is_rollback_detected() => {
                let first = self
                    .with_ram(|r| !std::mem::replace(&mut r.alerted, true))
                    .unwrap_or(false);
                if first {
                    tracing::warn!(
                        "paste root rollback (crypto §23.5 check 6): pastes are off; the vault \
                         stays unlocked"
                    );
                    // The daemon's chain alert (as a manifest rollback), no lock.
                    let _ = vault.note_error(&c, &e).await;
                }
                drop(c);
                self.set_state(PasteServiceState::RollbackDetected);
                false
            }
            Err(e) if e.code() == "paste_root_stale_epoch" => {
                drop(c);
                self.set_state(PasteServiceState::NeedsReset);
                let first = self
                    .with_ram(|r| !std::mem::replace(&mut r.reset_noticed, true))
                    .unwrap_or(false);
                if first {
                    tracing::info!("paste root sealed to an older user key: pastes need a reset");
                    self.notifier.show(Notice {
                        summary: "Pastes need a reset".into(),
                        body: "Open Password Vault to reset them.".into(),
                        copy: None,
                        open: true,
                        toast: false,
                    });
                }
                false
            }
            Err(e) => {
                tracing::info!(code = e.code(), "paste root unavailable");
                let _ = vault.note_error(&c, &e).await;
                drop(c);
                if let Ok(d) = self.daemon() {
                    d.check_alive(vault);
                }
                self.set_state(PasteServiceState::Unavailable);
                false
            }
        }
    }

    /// Lists, opens what isn't held (not one-time pastes), then notifies and auto-copies per
    /// `mode`. Errors are logged and reflected in the state.
    async fn refresh(&self, vault: &Arc<Vault<T>>, mode: Mode) {
        let _turn = self.refresh_turn.lock().await;
        let state = lock(&self.inner).state;
        if state != PasteServiceState::Ready && !self.check_root(vault).await {
            return;
        }
        let Some(list) = self.list_and_open(vault, true).await else {
            return;
        };
        let (me, arrivals) = {
            let c = vault.client().await;
            let me = c.device_state().device_id;
            let opened = |id: &PasteId| {
                c.cached_paste(id).map(|p| match &p.body.content {
                    PasteContent::Text(t) => (p.body.secret, PasteKind::Text, t.len() as u64),
                    PasteContent::File(f) => (p.body.secret, view::file_kind(&f.mime), f.size),
                })
            };
            let known = lock(&self.inner)
                .unlock
                .as_ref()
                .map(|r| r.known.clone())
                .unwrap_or_default();
            (me, view::arrivals(&list, &known, opened))
        };
        let (first, started_ms) = self
            .with_ram(|r| {
                let first = r.list.is_none();
                r.known
                    .extend(list.entries.iter().map(|e| e.header.paste_id));
                r.list = Some(list);
                (first, r.started_ms)
            })
            .unwrap_or((true, u64::MAX));
        // D105 (b), audit run 2 (paste.md §5.2, §5.3): notified or auto-copied only through a
        // nudge, when not seen before in this unlock, and when the sender-bound creation time lies
        // in this unlock and the live window. Everything else is listed only.
        let arrivals = view::live_only(
            arrivals,
            mode == Mode::Live && !first,
            started_ms,
            wall_ms(),
        );
        let s = self.settings();
        if s.notifications {
            let names = lock(&self.inner)
                .unlock
                .as_ref()
                .map(|r| r.names.clone())
                .unwrap_or_default();
            for a in view::notified(&arrivals, me) {
                let sender = names
                    .get(&a.sender)
                    .map_or_else(|| "another device".to_owned(), |n| plain(n, NAME_MAX));
                let (summary, body) = view::notice_text(a, &sender);
                let can_copy = a.one_time
                    || matches!(a.kind, Some(PasteKind::Text | PasteKind::Image))
                    || (a.kind.is_none() && !a.has_blob);
                self.notifier.show(Notice {
                    summary,
                    body,
                    copy: can_copy.then_some(a.id),
                    open: true,
                    toast: false,
                });
            }
        }
        if s.auto_copy
            && mode == Mode::Live
            && let Some(a) = view::auto_copy_pick(&arrivals, me, true)
        {
            let id = a.id;
            match self.copy_content(vault, id, true).await {
                Ok(_) => tracing::info!("paste: auto-copied a received paste"),
                Err(e) => tracing::info!(code = ?e.code, "paste: auto-copy not done"),
            }
        }
        self.changed();
    }

    /// `GET /v1/pastes`, then opens the entries not held yet; returns the list with the states
    /// after the opens. `None` on an error (state set).
    async fn list_and_open(&self, vault: &Arc<Vault<T>>, retry: bool) -> Option<PasteList> {
        let mut c = vault.client().await;
        let mut list = match c.list_pastes().await {
            Ok(l) => l,
            Err(e) if e.code() == "paste_root_not_open" => {
                drop(c);
                self.set_state(PasteServiceState::Starting);
                return None;
            }
            Err(e) => {
                tracing::info!(code = e.code(), "paste list failed");
                let _ = vault.note_error(&c, &e).await;
                drop(c);
                if let Ok(d) = self.daemon() {
                    d.check_alive(vault);
                }
                self.set_state(PasteServiceState::Unavailable);
                return None;
            }
        };
        // Pastes of another root epoch: another device reset the root. Verify the new one once.
        let other_root = list.entries.iter().any(|e| {
            matches!(e.state, PasteState::Unreadable(code) if code == "paste_root_epoch_mismatch")
        });
        if other_root && retry {
            drop(c);
            self.set_state(PasteServiceState::Starting);
            let ok = {
                let mut c = vault.client().await;
                matches!(
                    c.paste_root_status().await,
                    Ok(pvault_core::client::PasteRootStatus::Ready { .. })
                ) && vault.save(&c).is_ok()
            };
            if ok {
                self.set_state(PasteServiceState::Ready);
                return Box::pin(self.list_and_open(vault, false)).await;
            }
            self.check_root(vault).await;
            return None;
        }
        for id in list.to_fetch() {
            let r = c.open_paste(id).await.map(|_| ());
            let state = match r {
                Ok(()) => PasteState::Opened,
                Err(e) => match e {
                    ClientError::Core(_) => PasteState::Unreadable(e.code()),
                    _ => continue,
                },
            };
            if let Some(en) = list.entries.iter_mut().find(|en| en.header.paste_id == id) {
                en.state = state;
            }
        }
        if self.server_ok_names(&mut c, &list).await.is_err() {
            tracing::debug!("paste: device names not fetched");
        }
        drop(c);
        if lock(&self.inner).state != PasteServiceState::Ready {
            self.set_state(PasteServiceState::Ready);
        }
        Some(list)
    }

    /// Fetches the device list when the list names a device this unlock doesn't know.
    async fn server_ok_names(
        &self,
        c: &mut crate::backend::DaemonClient<T>,
        list: &PasteList,
    ) -> Result<(), ()> {
        let missing = {
            let i = lock(&self.inner);
            let Some(r) = i.unlock.as_ref() else {
                return Ok(());
            };
            list.entries.iter().any(|e| {
                !r.names.contains_key(&e.header.sender_device_id)
                    || e.header
                        .target_device_id
                        .is_some_and(|t| !r.names.contains_key(&t))
            }) || r.names.is_empty()
        };
        if !missing {
            return Ok(());
        }
        let devices = c.devices().await.map_err(|_| ())?;
        self.with_ram(|r| {
            r.names = devices.into_iter().map(|d| (d.device_id, d.name)).collect();
        });
        Ok(())
    }

    // --- views ----------------------------------------------------------------------------------

    /// The list as `trusted` may see it: a caller that isn't trusted doesn't get this device's
    /// clipboard-sync pastes ([`view::hidden_from_untrusted`], D106).
    async fn list_view(&self, vault: &Arc<Vault<T>>, trusted: bool) -> PasteListView {
        // The lifetime cap (D90) for the pickers: fetched once per unlock.
        let _ = self.max_lifetime_s(vault).await;
        let c = vault.client().await;
        let i = lock(&self.inner);
        let mut v = PasteListView {
            state: i.state,
            live: i.live,
            ..PasteListView::default()
        };
        if let Some(r) = i.unlock.as_ref() {
            v.max_file_bytes = r.max_file_bytes;
            v.max_lifetime_s = r.max_lifetime_s.flatten();
            if let Some(list) = &r.list {
                v.seq = Some(list.seq);
                let d = view::Devices {
                    me: r.me,
                    names: &r.names,
                };
                v.entries = list
                    .entries
                    .iter()
                    .filter(|e| {
                        // Deleted or taken here since the list: the core forgot it.
                        !(e.state == PasteState::Opened
                            && c.cached_paste(&e.header.paste_id).is_none())
                    })
                    .filter(|e| {
                        trusted
                            || !view::hidden_from_untrusted(
                                &e.header,
                                c.cached_paste(&e.header.paste_id),
                                r.me,
                            )
                    })
                    .map(|e| {
                        let mut e2 = e.clone();
                        // Opened since the list (a Take, a Copy).
                        if let Some(p) = c.cached_paste(&e.header.paste_id) {
                            e2.state = PasteState::Opened;
                            e2.header = p.header.clone();
                        }
                        view::summary(&e2, c.cached_paste(&e.header.paste_id), &d)
                    })
                    .collect();
            }
        }
        v
    }

    async fn one_summary(&self, vault: &Arc<Vault<T>>, id: PasteId) -> Option<PasteSummary> {
        let v = self.list_view(vault, true).await;
        let id = id.to_b64url();
        v.entries.into_iter().find(|e| e.id == id)
    }

    // --- operations -----------------------------------------------------------------------------

    /// Review M6: a request while the server was unavailable lists again first (it may be back),
    /// instead of failing until the next nudge.
    async fn need_ready(&self) -> Result<(), IpcError> {
        if lock(&self.inner).state == PasteServiceState::Unavailable
            && let Ok(vault) = self.vault()
        {
            self.refresh(&vault, Mode::Quiet).await;
        }
        let s = lock(&self.inner).state;
        if s == PasteServiceState::Ready {
            Ok(())
        } else {
            Err(IpcError::new(ErrorCode::Unsupported, state_message(s)))
        }
    }

    /// Review M6: while the service is `Unavailable`, list again with a back-off (1 s doubling to
    /// 30 s), whatever the socket does.
    async fn unavailable_retry(&self, vault: &Arc<Vault<T>>) {
        let mut delay = socket::BACKOFF_MIN;
        loop {
            tokio::time::sleep(delay).await;
            if lock(&self.inner).state != PasteServiceState::Unavailable {
                delay = socket::BACKOFF_MIN;
                continue;
            }
            self.refresh(vault, Mode::Quiet).await;
            delay = retry_delay(delay, lock(&self.inner).state);
        }
    }

    /// Opens `id` if it isn't held: a one-time paste is taken (`take_one_time`), else fetched.
    async fn ensure_open(
        &self,
        vault: &Arc<Vault<T>>,
        id: PasteId,
        take_one_time: bool,
    ) -> Result<(), IpcError> {
        let mut c = vault.client().await;
        if c.cached_paste(&id).is_some() {
            return Ok(());
        }
        let one_time = self
            .with_ram(|r| {
                r.list.as_ref().and_then(|l| {
                    l.entries
                        .iter()
                        .find(|e| e.header.paste_id == id)
                        .map(|e| e.header.burn)
                })
            })
            .flatten()
            .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no such paste"))?;
        let r = if one_time {
            if !take_one_time {
                return Err(bad("a one-time paste: take it first"));
            }
            c.take_paste(id).await.map(|_| ())
        } else {
            c.open_paste(id).await.map(|_| ())
        };
        match r {
            Ok(()) => Ok(()),
            Err(e) => Err(match e {
                ClientError::Core(_) => paste_err(&e),
                _ => vault.note_error(&c, &e).await,
            }),
        }
    }

    /// A one-time paste this device hasn't taken yet (its content, Secret flag included, is
    /// unknown until the Take, which deletes it on the server).
    async fn waiting_one_time(&self, vault: &Arc<Vault<T>>, id: PasteId) -> bool {
        if vault.client().await.cached_paste(&id).is_some() {
            return false;
        }
        self.with_ram(|r| {
            r.list.as_ref().is_some_and(|l| {
                l.entries
                    .iter()
                    .any(|e| e.header.paste_id == id && e.header.burn)
            })
        })
        .unwrap_or(false)
    }

    fn is_secret(c: &crate::backend::DaemonClient<T>, id: &PasteId) -> Result<bool, IpcError> {
        c.cached_paste(id)
            .map(|p| p.body.secret)
            .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no such paste"))
    }

    /// The TM-R40 approval when the caller isn't trusted.
    async fn approve(&self, caller: &PasteCaller, what: &str) -> Result<(), IpcError> {
        if caller.trusted {
            return Ok(());
        }
        let d = self.daemon()?;
        let vault = self.vault()?;
        let peer = PeerInfo {
            uid: 0,
            pid: caller.pid,
            client: caller.client,
            conn_id: caller.conn_id,
        };
        tracing::info!(
            conn = caller.conn_id,
            "paste release to a non-owner connection: approval"
        );
        d.approve_release_to(
            caller.pid,
            &vault,
            Release {
                what: what.to_owned(),
                item: None,
                requester: describe_peer(&peer),
            },
        )
        .await
    }

    /// The content of an opened paste for the clipboard: (type, bytes, Secret).
    async fn clip_content(
        &self,
        vault: &Arc<Vault<T>>,
        id: PasteId,
    ) -> Result<(&'static str, Zeroizing<Vec<u8>>, bool), IpcError> {
        let mut c = vault.client().await;
        let p = c
            .cached_paste(&id)
            .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no such paste"))?;
        let secret = p.body.secret;
        match &p.body.content {
            PasteContent::Text(t) => Ok((
                TEXT_MIME,
                Zeroizing::new(t.expose_secret().as_bytes().to_vec()),
                secret,
            )),
            PasteContent::File(f) if view::file_kind(&f.mime) == PasteKind::Image => {
                let bytes = match c.download_paste_file(id).await {
                    Ok(b) => b,
                    Err(e) => {
                        return Err(match e {
                            ClientError::Core(_) => paste_err(&e),
                            _ => vault.note_error(&c, &e).await,
                        });
                    }
                };
                let bytes = Zeroizing::new(bytes.expose_secret().to_vec());
                let mime = clip::sniff_image(&bytes)
                    .ok_or_else(|| bad("not an image the clipboard takes; save the file"))?;
                Ok((mime, bytes, secret))
            }
            PasteContent::File(_) => Err(bad("files are saved, not copied")),
        }
    }

    /// Puts a paste on the clipboard (Copy, a notification's Copy, auto-copy). A one-time paste is
    /// taken first. Returns the seconds until the clear (0: not cleared, it isn't Secret).
    async fn copy_content(
        &self,
        vault: &Arc<Vault<T>>,
        id: PasteId,
        auto: bool,
    ) -> Result<u32, IpcError> {
        self.ensure_open(vault, id, true).await?;
        let (mime, bytes, secret) = self.clip_content(vault, id).await?;
        self.write_clip(mime, bytes, secret, auto).await
    }

    /// Puts `bytes` on the clipboard. Review M2: the write, the lock check after it and the
    /// clear are one spawned task the caller awaits, so a caller dropped at the lock (the request
    /// is cancelled) can't skip the check: a copy that lands after a lock is cleared at once.
    async fn write_clip(
        &self,
        mime: &'static str,
        bytes: Zeroizing<Vec<u8>>,
        secret: bool,
        auto: bool,
    ) -> Result<u32, IpcError> {
        let d = self.daemon()?;
        let epochs = d.lock_epoch_watch();
        let epoch = *epochs.borrow();
        let fp = Fingerprint::of(&bytes)
            .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?;
        // Into the loop guard before the write: the watcher sees the change right after.
        self.with_ram(|r| {
            if auto {
                r.gate.auto_copied(&bytes, Instant::now());
            } else {
                r.gate.copied(&bytes);
            }
        });
        let secs = if secret {
            match d.policy().clipboard_clear_seconds {
                0 => pvault_native::clipboard::DEFAULT_CLEAR_SECONDS,
                s => s.min(600),
            }
        } else {
            0
        };
        let clip = self.clip.clone();
        let task_fp = fp.clone();
        let task = tokio::spawn(async move {
            let c = clip.clone();
            tokio::task::spawn_blocking(move || c.write(mime, &bytes))
                .await
                .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?
                .map_err(|e| IpcError::new(ErrorCode::Unsupported, e))?;
            if *epochs.borrow() != epoch {
                let c = clip.clone();
                let _ = tokio::task::spawn_blocking(move || c.clear_if(mime, &task_fp)).await;
                return Err(IpcError::new(
                    ErrorCode::Locked,
                    "the vault locked; the copy was cleared",
                ));
            }
            if secs > 0 {
                // The daemon outlives the 30 s (D22): the clear runs here, if it still holds the
                // copy.
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(secs.into())).await;
                    let _ =
                        tokio::task::spawn_blocking(move || clip.clear_if(mime, &task_fp)).await;
                });
            }
            Ok(())
        });
        task.await
            .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))??;
        self.with_ram(|r| {
            r.last_copy = Some(LastCopy {
                fp: fp.clone(),
                mime,
                secret,
            });
        });
        Ok(secs)
    }

    async fn get_text(
        &self,
        caller: &PasteCaller,
        id: &str,
        reveal: bool,
    ) -> Result<Reply, IpcError> {
        self.need_ready().await?;
        let vault = self.vault()?;
        let id = parse_paste(id)?;
        self.ensure_open(&vault, id, false).await?;
        let secret = Self::is_secret(&*vault.client().await, &id)?;
        if secret {
            if !reveal {
                return Err(bad("a Secret paste: reveal it to show it"));
            }
            self.approve(caller, "a Secret paste").await?;
        }
        let c = vault.client().await;
        let p = c
            .cached_paste(&id)
            .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no such paste"))?;
        let text = p.body.text_value().ok_or_else(|| bad("not a text paste"))?;
        Ok(Reply::PasteText {
            paste_id: id.to_b64url(),
            text: pvault_native::ipc::SecretField::from_str_copy(text),
            secret,
        })
    }

    async fn copy(&self, caller: &PasteCaller, id: &str) -> Result<Reply, IpcError> {
        self.need_ready().await?;
        let vault = self.vault()?;
        let id = parse_paste(id)?;
        // The tray panel: its gate for every copy, like item copies (TM-R54). Review L3: a
        // one-time paste that may be Secret is approved before the copy takes it.
        let mut approved = false;
        if caller.panel {
            self.approve(caller, "a paste (to the clipboard)").await?;
            approved = true;
        } else if self.waiting_one_time(&vault, id).await {
            self.approve(caller, "a one-time paste (to the clipboard)")
                .await?;
            approved = true;
        }
        self.ensure_open(&vault, id, true).await?;
        let (mime, bytes, secret) = self.clip_content(&vault, id).await?;
        if secret && !approved {
            self.approve(caller, "a Secret paste (to the clipboard)")
                .await?;
        }
        let secs = self.write_clip(mime, bytes, secret, false).await?;
        self.changed();
        Ok(Reply::Copied {
            clear_after_seconds: secs,
        })
    }

    /// [`Request::PastePreview`]: an image paste's thumbnail, decoded here (paste.md §10).
    async fn preview(
        &self,
        caller: &PasteCaller,
        id: &str,
        reveal: bool,
    ) -> Result<Reply, IpcError> {
        self.need_ready().await?;
        let vault = self.vault()?;
        let id = parse_paste(id)?;
        self.ensure_open(&vault, id, false).await?;
        let secret = {
            let c = vault.client().await;
            let p = c
                .cached_paste(&id)
                .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no such paste"))?;
            match &p.body.content {
                PasteContent::File(_) => {}
                PasteContent::Text(_) => return Err(bad("not an image paste")),
            }
            p.body.secret
        };
        // Secret: only revealed, and from a connection that isn't trusted after the touch, like
        // `PasteGet` (paste.md §6).
        if secret {
            if !reveal {
                return Err(bad("a Secret image: reveal it to show it"));
            }
            self.approve(caller, "a Secret image paste").await?;
        }
        let limit = self.max_file_bytes(&vault).await;
        // Review M4: one decode at a time, daemon-wide; one that waited past a lock is skipped
        // (the request itself is dropped at the lock too).
        static DECODES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
        let epochs = self.daemon()?.lock_epoch_watch();
        let epoch = *epochs.borrow();
        let _turn = DECODES
            .acquire()
            .await
            .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?;
        if *epochs.borrow() != epoch {
            return Err(IpcError::new(ErrorCode::Locked, "the vault is locked"));
        }
        let bytes = {
            let mut c = vault.client().await;
            match c.download_paste_file(id).await {
                Ok(b) => b,
                Err(e) => {
                    return Err(match e {
                        ClientError::Core(_) => paste_err(&e),
                        _ => vault.note_error(&c, &e).await,
                    });
                }
            }
        };
        // Decoding is CPU work on untrusted bytes: off the runtime, and a panic in a decoder ends
        // only that task.
        let p = tokio::task::spawn_blocking(move || preview::preview(bytes.expose_secret(), limit))
            .await
            .map_err(|_| IpcError::new(ErrorCode::BadRequest, "the image doesn't decode"))?
            .map_err(|e| IpcError::new(ErrorCode::BadRequest, e.to_string()))?;
        Ok(Reply::PastePreview {
            paste_id: id.to_b64url(),
            width: p.width,
            height: p.height,
            rgba: pvault_native::ipc::SecretField::from_slice(&p.rgba),
            secret,
        })
    }

    /// [`Request::PasteType`]: the picker's "Type the latest paste" (paste.md §8.3). The daemon
    /// types it through the hotkey-fill path; a Secret paste after the fill's approval.
    async fn type_paste(&self, fill_id: u64, id: &str) -> Result<Reply, IpcError> {
        self.need_ready().await?;
        let d = self.daemon()?;
        let vault = self.vault()?;
        let fill = d.backend().fill().ok_or_else(|| {
            IpcError::new(
                ErrorCode::Unsupported,
                "hotkey fill needs Hyprland; the daemon did not find it",
            )
        })?;
        let id = parse_paste(id)?;
        // Review L3: the target first (nothing is opened for a target that is gone), and a
        // one-time paste is never taken here: take it first (its kind and Secret flag are unknown
        // until then).
        fill.check_target(fill_id)?;
        if self.waiting_one_time(&vault, id).await {
            return Err(bad("a one-time paste: take it first"));
        }
        self.ensure_open(&vault, id, false).await?;
        let (text, secret, sender) = {
            let c = vault.client().await;
            let p = c
                .cached_paste(&id)
                .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no such paste"))?;
            let text = p.body.text_value().ok_or_else(|| bad("not a text paste"))?;
            (
                SecretString::from_str_copy(text),
                p.body.secret,
                p.header.sender_device_id,
            )
        };
        self.changed();
        let from = lock(&self.inner)
            .unlock
            .as_ref()
            .and_then(|r| r.names.get(&sender).map(|n| plain(n, NAME_MAX)))
            .unwrap_or_else(|| "another device".into());
        let typed = crate::backend::TypeText {
            fill_id,
            label: if secret {
                format!("a Secret paste from {from}")
            } else {
                format!("a paste from {from}")
            },
            text,
            secret,
        };
        fill.type_text(d.backend(), &vault, d.prompter(), typed)
            .await?;
        Ok(Reply::Ok)
    }

    async fn take(&self, id: &str) -> Result<Reply, IpcError> {
        self.need_ready().await?;
        let vault = self.vault()?;
        let id = parse_paste(id)?;
        {
            let mut c = vault.client().await;
            if let Err(e) = c.take_paste(id).await {
                return Err(match e {
                    ClientError::Core(_) => paste_err(&e),
                    _ => vault.note_error(&c, &e).await,
                });
            }
        }
        self.changed();
        self.one_summary(&vault, id)
            .await
            .map(Reply::Paste)
            .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no such paste"))
    }

    async fn save_file(
        &self,
        caller: &PasteCaller,
        id: &str,
        path: &str,
    ) -> Result<Reply, IpcError> {
        self.need_ready().await?;
        let vault = self.vault()?;
        let id = parse_paste(id)?;
        let path = std::path::PathBuf::from(path);
        if !path.is_absolute() {
            return Err(bad("the path must be absolute"));
        }
        // Review L3: the approval before a Take.
        let mut approved = false;
        if self.waiting_one_time(&vault, id).await {
            self.approve(caller, "a one-time paste (saved to a file)")
                .await?;
            approved = true;
        }
        self.ensure_open(&vault, id, true).await?;
        if !approved && Self::is_secret(&*vault.client().await, &id)? {
            self.approve(caller, "a Secret paste (saved to a file)")
                .await?;
        }
        let bytes = {
            let mut c = vault.client().await;
            match c.download_paste_file(id).await {
                Ok(b) => b,
                Err(e) => {
                    return Err(match e {
                        ClientError::Core(_) => paste_err(&e),
                        _ => vault.note_error(&c, &e).await,
                    });
                }
            }
        };
        tokio::task::spawn_blocking(move || write_new(&path, bytes))
            .await
            .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    IpcError::new(
                        ErrorCode::Conflict,
                        "a file with that name already exists there; choose another name",
                    )
                } else {
                    IpcError::new(ErrorCode::BadRequest, format!("can't write the file: {e}"))
                }
            })?;
        Ok(Reply::Ok)
    }

    async fn change(&self, id: &str, req: Request) -> Result<Reply, IpcError> {
        self.need_ready().await?;
        let vault = self.vault()?;
        let pid = parse_paste(id)?;
        // D90: "Keep forever" (or a longer lifetime than the server's cap) is refused here, as the
        // server would.
        if let Request::PasteSetExpiry { lifetime, .. } = &req {
            let cap = self.max_lifetime_s(&vault).await;
            if lifetime.ms().is_some() && !lifetime.allowed_under(cap) {
                return Err(capped(cap));
            }
        }
        {
            let mut c = vault.client().await;
            let r = match req {
                Request::PastePin { pinned, .. } => {
                    c.set_paste_pinned(pid, pinned).await.map(|_| ())
                }
                Request::PasteSetExpiry { lifetime, .. } => {
                    let ms = lifetime.ms().ok_or_else(|| bad("unknown lifetime"))?;
                    c.set_paste_expiry(pid, ms).await.map(|_| ())
                }
                Request::PasteDelete { .. } => c.delete_paste(pid).await,
                _ => return Err(bad("not a paste change")),
            };
            if let Err(e) = r {
                return Err(match e {
                    ClientError::Core(_) => paste_err(&e),
                    _ => vault.note_error(&c, &e).await,
                });
            }
        }
        self.refresh(&vault, Mode::Quiet).await;
        match self.one_summary(&vault, pid).await {
            Some(s) => Ok(Reply::Paste(s)),
            None => Ok(Reply::Ok),
        }
    }

    async fn save_to_vault(
        &self,
        caller: &PasteCaller,
        id: &str,
        vault_id: Option<&str>,
    ) -> Result<Reply, IpcError> {
        self.need_ready().await?;
        let vault = self.vault()?;
        let pid = parse_paste(id)?;
        self.ensure_open(&vault, pid, false).await?;
        // Review L6: a Secret paste into the vault is a release like a reveal.
        if Self::is_secret(&*vault.client().await, &pid)? {
            self.approve(caller, "a Secret paste (saved to the vault)")
                .await?;
        }
        let (vid, edit) = {
            let c = vault.client().await;
            let vid = match vault_id {
                Some(v) => VaultId::from_b64url(v).map_err(|_| bad("bad vault id"))?,
                None => c
                    .personal_vault_id()
                    .map_err(|e| crate::backend::ipc_error(&ClientError::from(e)))?,
            };
            if c.is_keyring_vault(&vid).unwrap_or(true) {
                return Err(bad("a paste can't be saved into the Keyring vault"));
            }
            let edit = c.paste_to_note(&pid, vid).map_err(|e| paste_err(&e))?;
            (vid, edit)
        };
        let item = edit.item_id;
        let (item, revision) = vault.commit(vid, item, vec![edit]).await?;
        Ok(Reply::ItemSaved { item, revision })
    }

    fn resolve_target(t: &PasteTarget) -> Result<Option<DeviceId>, IpcError> {
        match t {
            PasteTarget::All => Ok(None),
            PasteTarget::Device(id) => DeviceId::from_b64url(id)
                .map(Some)
                .map_err(|_| bad("bad device id")),
            PasteTarget::Unknown => Err(bad("unknown target")),
        }
    }

    async fn max_file_bytes(&self, vault: &Arc<Vault<T>>) -> u64 {
        if let Some(Some(m)) = self.with_ram(|r| r.max_file_bytes) {
            return m;
        }
        self.fetch_limits(vault)
            .await
            .map_or(pvault_core::paste::DEFAULT_MAX_FILE_BYTES, |(m, _)| m)
    }

    /// The server's paste lifetime cap in seconds (D90, `GET /v1/meta` `paste_max_lifetime_s`):
    /// `None` = no cap, or the server can't be asked now (it refuses "never" itself then).
    async fn max_lifetime_s(&self, vault: &Arc<Vault<T>>) -> Option<u64> {
        if let Some(Some(cap)) = self.with_ram(|r| r.max_lifetime_s) {
            return cap;
        }
        self.fetch_limits(vault).await.and_then(|(_, cap)| cap)
    }

    /// Fetches `GET /v1/meta` and keeps the paste limits for this unlock (a failure keeps
    /// nothing, so the next call asks again).
    async fn fetch_limits(&self, vault: &Arc<Vault<T>>) -> Option<(u64, Option<u64>)> {
        let m = vault.client().await.meta().await.ok()?;
        let bytes = m
            .paste_max_file_bytes
            .unwrap_or(pvault_core::paste::DEFAULT_MAX_FILE_BYTES)
            .min(pvault_core::paste::MAX_FILE_BYTES_CEILING);
        let cap = m.paste_max_lifetime_s;
        self.with_ram(|r| {
            r.max_file_bytes = Some(bytes);
            r.max_lifetime_s = Some(cap);
        });
        Some((bytes, cap))
    }

    async fn send(&self, caller: &PasteCaller, draft: PasteDraftView) -> Result<Reply, IpcError> {
        self.need_ready().await?;
        let vault = self.vault()?;
        let s = self.settings();
        let limit = self.max_file_bytes(&vault).await;
        let PasteDraftView {
            content,
            target,
            lifetime,
            mut secret,
            mut once,
            pinned,
            title,
            page_url,
            toast,
        } = draft;
        // §7.3 rules 1–2 for a manual "Send clipboard" too (orchestrator 2026-11-22): the vault's
        // own last copy, or an offer marked secret by its owner.
        let mut clip_secret = false;
        let (content, source, guard): (DraftContent, PasteSource, Zeroizing<Vec<u8>>) =
            match content {
                PasteSendContent::Text(f) => {
                    let t = f.into_secret_string().ok_or_else(|| bad("not UTF-8"))?;
                    let src = if page_url.is_some() {
                        PasteSource::Page
                    } else {
                        PasteSource::Typed
                    };
                    let t = if t.expose_secret().is_empty() {
                        match &page_url {
                            Some(u) => SecretString::from_str_copy(u),
                            None => return Err(bad("an empty paste")),
                        }
                    } else {
                        t
                    };
                    let g = Zeroizing::new(t.expose_secret().as_bytes().to_vec());
                    (DraftContent::Text(t), src, g)
                }
                PasteSendContent::File { path } => {
                    let path = std::path::PathBuf::from(path);
                    if !path.is_absolute() {
                        return Err(bad("the path must be absolute"));
                    }
                    let (name, mime, bytes) =
                        tokio::task::spawn_blocking(move || read_file(&path, limit))
                            .await
                            .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))??;
                    let g = Zeroizing::new(bytes.expose_secret().to_vec());
                    (
                        DraftContent::File {
                            name,
                            mime,
                            bytes,
                            width: None,
                            height: None,
                        },
                        PasteSource::Typed,
                        g,
                    )
                }
                PasteSendContent::FromClipboard => {
                    let clip = self.clip.clone();
                    let max = usize::try_from(limit).unwrap_or(usize::MAX);
                    let offer = tokio::task::spawn_blocking(move || {
                        clip.read(ReadWant {
                            image_first: false,
                            images: true,
                            max_image: max,
                        })
                    })
                    .await
                    .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?
                    .map_err(|e| IpcError::new(ErrorCode::Unsupported, format!("clipboard: {e}")))?
                    .ok_or_else(|| bad("the clipboard is empty"))?;
                    let hint = match self.recheck(&offer).await {
                        Recheck::Same => offer.hint_secret,
                        Recheck::HintAppeared => true,
                        Recheck::Changed => {
                            return Err(IpcError::new(
                                ErrorCode::Conflict,
                                "the clipboard changed while it was read; send it again",
                            ));
                        }
                    };
                    // D106 (D105 (c)'s sibling): rule 1 compares the clipboard with the daemon's
                    // last copy. For a caller that isn't trusted its outcome would say whether a
                    // value it put on the clipboard equals what the vault copied last, so that
                    // caller gets the hint only and says Secret itself.
                    clip_secret =
                        hint || (caller.trusted && self.is_own_copy(offer.content.bytes()));
                    match offer.content {
                        ClipContent::Text(b) => {
                            let t = std::str::from_utf8(&b)
                                .map_err(|_| bad("the clipboard text is not UTF-8"))?;
                            if t.trim().is_empty() {
                                return Err(bad("the clipboard is empty"));
                            }
                            let t = SecretString::from_str_copy(t);
                            (DraftContent::Text(t), PasteSource::Clipboard, b)
                        }
                        ClipContent::Png(b) => (
                            DraftContent::File {
                                name: "clipboard.png".into(),
                                mime: PNG_MIME.into(),
                                bytes: SecretBytes::from_slice(&b),
                                width: None,
                                height: None,
                            },
                            PasteSource::Clipboard,
                            b,
                        ),
                    }
                }
                PasteSendContent::Unknown => return Err(bad("unknown paste content")),
            };
        let target = Self::resolve_target(target.as_ref().unwrap_or(&s.default_target))?;
        let cap = self.max_lifetime_s(&vault).await;
        let (mut lifetime_ms, chosen) = match lifetime {
            None => (s.default_lifetime_under(cap).ms().flatten(), false),
            Some(l) => {
                let ms = l.ms().ok_or_else(|| bad("unknown lifetime"))?;
                if !l.allowed_under(cap) {
                    return Err(capped(cap));
                }
                (ms, true)
            }
        };
        if let Some((sec, o, l)) = clip_secret_rule(clip_secret, secret, chosen) {
            tracing::info!("paste: clipboard content marked secret (own copy or hint)");
            secret = sec;
            once = o || once;
            if let Some(l) = l {
                lifetime_ms = Some(l);
            }
        }
        let text = matches!(content, DraftContent::Text(_));
        let d = PasteDraft {
            content,
            secret,
            once,
            pinned,
            lifetime_ms,
            target,
            title,
            source: Some(source),
            page_url,
            // Audit run 2, D105 (c): the vault match (§4 "Auto-Secret on send") only for a
            // trusted caller. For any other connection its outcome (the reply's `auto_secret`, the
            // summary's Secret and one-time flags) would say whether a text it chose equals a
            // masked vault value, with no touch; that caller says Secret itself.
            auto_secret: text && caller.trusted,
            lifetime_chosen: chosen,
            max_file_bytes: Some(limit),
        };
        let (header, auto) = self.upload(&vault, d).await?;
        self.with_ram(|r| {
            r.gate.sent(&guard);
            r.known.insert(header.paste_id);
        });
        drop(guard);
        // The summary from what was sent (a device may take it before the next list).
        let paste = {
            let c = vault.client().await;
            let names = lock(&self.inner)
                .unlock
                .as_ref()
                .map(|r| r.names.clone())
                .unwrap_or_default();
            let me = c.device_state().device_id;
            let entry = pvault_core::client::PasteListEntry {
                header: header.clone(),
                state: PasteState::Opened,
            };
            view::summary(
                &entry,
                c.cached_paste(&header.paste_id),
                &view::Devices { me, names: &names },
            )
        };
        self.refresh(&vault, Mode::Quiet).await;
        if toast {
            let to = match header.target_device_id {
                None => "all devices".to_owned(),
                Some(t) => lock(&self.inner)
                    .unlock
                    .as_ref()
                    .and_then(|r| r.names.get(&t).map(|n| plain(n, NAME_MAX)))
                    .unwrap_or_else(|| "your device".into()),
            };
            self.notifier.show(Notice {
                summary: format!("Sent to {to}"),
                body: String::new(),
                copy: None,
                open: false,
                toast: true,
            });
        }
        Ok(Reply::PasteSent(PasteSentView {
            paste,
            auto_secret: auto,
        }))
    }

    /// Prepares and uploads; a root reset elsewhere (`409 paste_root_epoch`) re-verifies the root
    /// and tries once more. The prepared paste (plaintext) is dropped before returning.
    async fn upload(
        &self,
        vault: &Arc<Vault<T>>,
        draft: PasteDraft,
    ) -> Result<(pvault_core::paste::PasteHeader, bool), IpcError> {
        let mut c = vault.client().await;
        let p = c.prepare_paste(draft).map_err(|e| paste_err(&e))?;
        let auto = p.auto_secret_applied;
        match c.upload_paste(&p).await {
            Ok(h) => Ok((h, auto)),
            Err(e) if e.is_api("paste_root_epoch") => {
                drop(p);
                drop(c);
                self.set_state(PasteServiceState::Starting);
                self.check_root(vault).await;
                Err(IpcError::new(
                    ErrorCode::Conflict,
                    "the paste key changed on another device; send it again",
                ))
            }
            Err(e) => Err(match e {
                ClientError::Core(_) => paste_err(&e),
                _ => vault.note_error(&c, &e).await,
            }),
        }
    }

    async fn set_settings(
        &self,
        caller: &PasteCaller,
        change: PasteSettingsChange,
    ) -> Result<Reply, IpcError> {
        let vault = self.vault()?;
        let _turn = self.settings_turn.lock().await;
        self.load_settings(&vault).await;
        let now = self.settings();
        now.apply(&change).map_err(bad)?;
        let cap = self.max_lifetime_s(&vault).await;
        if Stored::exceeds_cap(&change, cap) {
            return Err(capped(cap));
        }
        let loosened = now.loosened_by(&change);
        if !loosened.is_empty() && !caller.owner {
            self.confirm_loosening(&vault, &loosened).await?;
        }
        // Re-read after the prompt (another change may have landed meanwhile): the change applies
        // to the settings as they are now, and loosens nothing the prompt didn't show.
        let now = self.settings();
        let new = now.apply(&change).map_err(bad)?;
        if now
            .loosened_by(&change)
            .iter()
            .any(|l| !loosened.contains(l) && !caller.owner)
        {
            return Err(IpcError::new(
                ErrorCode::Conflict,
                "the settings changed meanwhile; try again",
            ));
        }
        let floor = self.settings_gen.load(std::sync::atomic::Ordering::SeqCst);
        match vault
            .save_anchored_file(
                settings::FILE,
                settings::LABEL,
                crate::backend::quick_anchor::Record::PasteSettings,
                &new.body(),
                floor,
            )
            .await
        {
            Ok(g) => {
                self.settings_gen
                    .fetch_max(g, std::sync::atomic::Ordering::SeqCst);
            }
            // Fails closed after a restart (the old file is gone): this run keeps the change.
            Err(e) => tracing::warn!(
                error = %e.message,
                "paste settings not saved (the defaults apply after a restart)"
            ),
        }
        for l in &loosened {
            tracing::info!("paste: {l} loosened");
        }
        lock(&self.inner).settings = Some(new.clone());
        self.sync_cfg.send_modify(|g| *g += 1);
        self.status_changed();
        Ok(Reply::PasteSettings(new.view(self.paused_until(), cap)))
    }

    /// The master password again for a change that loosens (review L8: a connection that isn't
    /// the owner).
    async fn confirm_loosening(
        &self,
        vault: &Arc<Vault<T>>,
        loosened: &[&'static str],
    ) -> Result<(), IpcError> {
        let d = self.daemon()?;
        let changes = loosened
            .iter()
            .map(|l| SettingChange {
                label: format!("Paste {l}"),
                from: "off".into(),
                to: "on".into(),
            })
            .collect();
        let purpose = if loosened.contains(&"clipboard sync") || loosened.contains(&"resume") {
            "send everything you copy on this computer while the vault is unlocked to your devices"
        } else if loosened.contains(&"auto-copy") {
            "put pastes from your other devices on this computer's clipboard"
        } else {
            "send more of your clipboard to your devices, or keep it longer"
        };
        d.backend()
            .confirm_master_password(vault, d.prompter(), purpose, changes)
            .await
    }

    /// `PasteSyncPause`: pausing tightens (anyone); resuming a pause that runs loosens (review
    /// L8: the owner, or the master password again).
    async fn pause_request(&self, caller: &PasteCaller, seconds: u64) -> Result<Reply, IpcError> {
        if seconds == 0 && self.paused_until().is_some() && !caller.owner {
            let vault = self.vault()?;
            self.confirm_loosening(&vault, &["resume"]).await?;
        }
        Ok(Reply::PasteSettings(self.pause(seconds)))
    }

    fn pause(&self, seconds: u64) -> PasteSettingsView {
        let until = (seconds > 0).then(|| {
            wall_ms().saturating_add(seconds.min(MAX_PAUSE.as_secs()).saturating_mul(1000))
        });
        lock(&self.inner).paused_until = until;
        tracing::info!(seconds, "paste: clipboard sync pause");
        self.sync_cfg.send_modify(|g| *g += 1);
        self.status_changed();
        // The tray's "Resume" turns back into "Pause" when the pause runs out.
        if let Some(until) = until
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            let daemon = self.daemon.clone();
            rt.spawn(async move {
                tokio::time::sleep(Duration::from_millis(until.saturating_sub(wall_ms()) + 50))
                    .await;
                if let Some(d) = daemon.upgrade() {
                    let _ = d.events_sender().send(Event::StateChanged(d.status()));
                }
            });
        }
        self.settings().view(
            self.paused_until(),
            self.with_ram(|r| r.max_lifetime_s).flatten().flatten(),
        )
    }

    async fn reset(&self, caller: &PasteCaller) -> Result<Reply, IpcError> {
        if !caller.owner {
            return Err(IpcError::new(
                ErrorCode::Unauthorized,
                "only the connection that unlocked the vault may reset pastes",
            ));
        }
        let vault = self.vault()?;
        let _turn = self.refresh_turn.lock().await;
        {
            let mut c = vault.client().await;
            match c.reset_paste_root().await {
                Ok(epoch) => {
                    tracing::info!(epoch, "paste root reset");
                    if let Err(e) = vault.save(&c) {
                        tracing::warn!(error = %e.message, "paste: device state not saved");
                    }
                }
                Err(e) => {
                    return Err(match e {
                        ClientError::Core(_) => paste_err(&e),
                        _ => vault.note_error(&c, &e).await,
                    });
                }
            }
        }
        self.with_ram(|r| {
            r.list = None;
            r.known.clear();
            r.alerted = false;
            r.reset_noticed = false;
        });
        self.set_state(PasteServiceState::Ready);
        drop(_turn);
        self.refresh(&vault, Mode::CatchUp).await;
        Ok(Reply::Pastes(self.list_view(&vault, caller.trusted).await))
    }

    /// D106: whether `request` names a paste that `caller` isn't shown
    /// ([`view::hidden_from_untrusted`]): it is answered as a paste that doesn't exist.
    async fn names_hidden_paste(&self, caller: &PasteCaller, request: &Request) -> bool {
        if caller.trusted {
            return false;
        }
        let id = match request {
            Request::PasteGet { paste_id, .. }
            | Request::PasteCopy { paste_id }
            | Request::PasteTake { paste_id }
            | Request::PasteSaveFile { paste_id, .. }
            | Request::PastePin { paste_id, .. }
            | Request::PasteSetExpiry { paste_id, .. }
            | Request::PasteDelete { paste_id }
            | Request::PasteSaveToVault { paste_id, .. }
            | Request::PastePreview { paste_id, .. }
            | Request::PasteType { paste_id, .. } => paste_id,
            _ => return false,
        };
        let (Ok(id), Ok(vault)) = (parse_paste(id), self.vault()) else {
            return false;
        };
        let c = vault.client().await;
        let i = lock(&self.inner);
        let Some(r) = i.unlock.as_ref() else {
            return false;
        };
        let plain = c.cached_paste(&id);
        let listed = r
            .list
            .as_ref()
            .and_then(|l| l.entries.iter().find(|e| e.header.paste_id == id));
        match (plain, listed) {
            (Some(p), _) => view::hidden_from_untrusted(&p.header, Some(p), r.me),
            (None, Some(e)) => view::hidden_from_untrusted(&e.header, None, r.me),
            (None, None) => false,
        }
    }

    async fn dispatch(&self, caller: PasteCaller, request: Request) -> Result<Reply, IpcError> {
        if self.names_hidden_paste(&caller, &request).await {
            return Err(IpcError::new(ErrorCode::NotFound, "no such paste"));
        }
        match request {
            Request::PasteList => {
                let vault = self.vault()?;
                let mut v = self.list_view(&vault, caller.trusted).await;
                // Review L5: the tray panel and the picker get summaries only, as little as they
                // show (the panel: the newest five).
                if caller.panel || caller.client == ClientKind::Picker {
                    view::for_quick_use(&mut v, caller.panel.then_some(PANEL_PASTES));
                }
                Ok(Reply::Pastes(v))
            }
            Request::PasteGet { paste_id, reveal } => {
                self.get_text(&caller, &paste_id, reveal).await
            }
            Request::PasteSend { draft } => self.send(&caller, draft).await,
            Request::PasteCopy { paste_id } => self.copy(&caller, &paste_id).await,
            Request::PasteTake { paste_id } => self.take(&paste_id).await,
            Request::PasteSaveFile { paste_id, path } => {
                self.save_file(&caller, &paste_id, &path).await
            }
            r @ (Request::PastePin { .. }
            | Request::PasteSetExpiry { .. }
            | Request::PasteDelete { .. }) => {
                let id = match &r {
                    Request::PastePin { paste_id, .. }
                    | Request::PasteSetExpiry { paste_id, .. }
                    | Request::PasteDelete { paste_id } => paste_id.clone(),
                    _ => String::new(),
                };
                self.change(&id, r).await
            }
            Request::PasteSaveToVault { paste_id, vault } => {
                self.save_to_vault(&caller, &paste_id, vault.as_deref())
                    .await
            }
            Request::GetPasteSettings => {
                let vault = self.vault()?;
                self.load_settings(&vault).await;
                let cap = self.max_lifetime_s(&vault).await;
                Ok(Reply::PasteSettings(
                    self.settings().view(self.paused_until(), cap),
                ))
            }
            Request::SetPasteSettings { change } => self.set_settings(&caller, change).await,
            Request::PasteSyncPause { seconds } => self.pause_request(&caller, seconds).await,
            Request::PasteReset => self.reset(&caller).await,
            Request::PastePreview { paste_id, reveal } => {
                self.preview(&caller, &paste_id, reveal).await
            }
            Request::PasteType { fill_id, paste_id } => self.type_paste(fill_id, &paste_id).await,
            _ => Err(IpcError::new(ErrorCode::Unsupported, "not a paste request")),
        }
    }

    /// A notification click.
    async fn action(&self, a: NoticeAction) {
        match a {
            NoticeAction::Copy(id) => {
                let Ok(vault) = self.vault() else { return };
                if let Err(e) = self.notice_copy(&vault, id).await {
                    tracing::info!(code = ?e.code, "paste: copy from the notification failed");
                }
                self.changed();
            }
            NoticeAction::Open => {
                if let Some(o) = self.daemon.upgrade().and_then(|d| d.window_opener()) {
                    tokio::task::spawn_blocking(move || o.open_window_on(Some("pastes")));
                }
            }
        }
    }

    /// A notification's Copy (review L2): a Secret or one-time paste follows the tray panel's gate
    /// (no touch while a factor was typed since the last lock, else the TM-R40 touch, before a
    /// one-time paste is taken); a plain paste copies at once.
    async fn notice_copy(&self, vault: &Arc<Vault<T>>, id: PasteId) -> Result<u32, IpcError> {
        let d = self.daemon()?;
        let one_time = self.waiting_one_time(vault, id).await;
        if !one_time {
            self.ensure_open(vault, id, false).await?;
        }
        let secret = !one_time && Self::is_secret(&*vault.client().await, &id)?;
        if (one_time || secret) && !d.factor_typed() {
            d.approve_release_to(
                None,
                vault,
                Release {
                    what: if one_time {
                        "a one-time paste (to the clipboard)".into()
                    } else {
                        "a Secret paste (to the clipboard)".into()
                    },
                    item: None,
                    requester: "a paste notification".into(),
                },
            )
            .await?;
        }
        self.copy_content(vault, id, false).await
    }

    // --- clipboard sync -------------------------------------------------------------------------

    async fn sync_loop(&self, vault: &Arc<Vault<T>>) {
        let mut cfg = self.sync_cfg.subscribe();
        loop {
            cfg.borrow_and_update();
            if !self.sync_active() {
                // Off or paused: wait for a change, or the pause's end.
                let wait = self.paused_until().map_or(Duration::from_secs(3600), |t| {
                    Duration::from_millis(t.saturating_sub(wall_ms()) + 50)
                });
                tokio::select! {
                    r = cfg.changed() => if r.is_err() { return },
                    () = tokio::time::sleep(wait) => {}
                }
                continue;
            }
            let (tx, mut rx) = mpsc::channel(64);
            let handle = match self.clip.watch(tx) {
                Ok(h) => h,
                Err(e) => {
                    tracing::warn!(error = %e, "clipboard sync: can't watch the clipboard");
                    tokio::select! {
                        r = cfg.changed() => if r.is_err() { return },
                        () = tokio::time::sleep(Duration::from_secs(60)) => {}
                    }
                    continue;
                }
            };
            tracing::info!("clipboard sync: watching");
            // What the clipboard held before (possibly copied while locked) is never sent.
            self.ignore_current().await;
            loop {
                tokio::select! {
                    r = cfg.changed() => {
                        if r.is_err() { return }
                        if !self.sync_active() { break }
                    }
                    s = rx.recv() => {
                        let Some(mut sensitive) = s else {
                            tracing::info!("clipboard sync: the watcher ended; restarting");
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            break;
                        };
                        // Debounce (150 ms): one change; any sensitive report counts.
                        loop {
                            tokio::select! {
                                () = tokio::time::sleep(sync::DEBOUNCE) => break,
                                more = rx.recv() => match more {
                                    Some(m) => sensitive |= m,
                                    None => break,
                                },
                            }
                        }
                        self.sync_change(vault, sensitive).await;
                    }
                }
            }
            drop(handle);
            tracing::info!("clipboard sync: stopped");
        }
    }

    async fn ignore_current(&self) {
        let clip = self.clip.clone();
        let images = self.settings().sync_images;
        let r = tokio::task::spawn_blocking(move || {
            clip.read(ReadWant {
                image_first: images,
                images,
                max_image: sync::MAX_IMAGE,
            })
        })
        .await;
        if let Ok(Ok(Some(o))) = r {
            self.with_ram(|r| r.gate.copied(o.content.bytes()));
        }
    }

    async fn sync_change(&self, vault: &Arc<Vault<T>>, sensitive: bool) {
        if !self.sync_active() || lock(&self.inner).state != PasteServiceState::Ready {
            return;
        }
        let s = self.settings();
        let clip = self.clip.clone();
        let images = s.sync_images;
        let offer = match tokio::task::spawn_blocking(move || {
            clip.read(ReadWant {
                image_first: images,
                images,
                max_image: sync::MAX_IMAGE,
            })
        })
        .await
        {
            Ok(Ok(Some(o))) => o,
            Ok(Ok(None)) => return,
            Ok(Err(e)) => {
                tracing::info!(error = %e, "clipboard sync: change not read");
                return;
            }
            Err(_) => return,
        };
        // Review L1: the offer again after the read. Other types now: the content changed under
        // the read (skip; the watcher reports the new one). A hint that appeared: Secret.
        let mut offer = offer;
        match self.recheck(&offer).await {
            Recheck::Same => {}
            Recheck::HintAppeared => offer.hint_secret = true,
            Recheck::Changed => {
                tracing::debug!("clipboard sync: changed while read; skipped");
                return;
            }
        }
        let bytes = offer.content.bytes();
        let text = matches!(offer.content, ClipContent::Text(_));
        let as_str = if text {
            match std::str::from_utf8(bytes) {
                Ok(t) => Some(t),
                Err(_) => {
                    tracing::info!("clipboard sync: change not sent (not UTF-8)");
                    return;
                }
            }
        } else {
            None
        };
        let blank = text && sync::is_blank(bytes);
        let own_copy = self.is_own_copy(bytes);
        let vault_match = match as_str {
            Some(t) if !blank => vault
                .client()
                .await
                .matches_vault_secret(t)
                .unwrap_or(false),
            _ => false,
        };
        let facts = ChangeFacts {
            text,
            blank,
            own_copy,
            hint_secret: offer.hint_secret,
            sensitive,
            vault_match,
        };
        let decision = self
            .with_ram(|r| r.gate.decide(bytes, facts, Instant::now()))
            .unwrap_or(SyncDecision::Skip("locked"));
        let secret = match decision {
            SyncDecision::Skip(why) => {
                if why.starts_with("rate") {
                    tracing::info!("clipboard sync: change not sent ({why})");
                } else {
                    tracing::debug!("clipboard sync: change not sent ({why})");
                }
                return;
            }
            SyncDecision::Send { secret } => secret,
        };
        let content = match &offer.content {
            ClipContent::Text(_) => {
                DraftContent::Text(SecretString::from_str_copy(as_str.unwrap_or_default()))
            }
            ClipContent::Png(b) => DraftContent::File {
                name: "clipboard.png".into(),
                mime: PNG_MIME.into(),
                bytes: SecretBytes::from_slice(b),
                width: None,
                height: None,
            },
        };
        drop(offer);
        let target = Self::resolve_target(&s.sync_target).unwrap_or(None);
        let lifetime_ms = if secret {
            Some(SYNC_SECRET_LIFETIME_MS)
        } else {
            s.sync_lifetime(self.max_lifetime_s(vault).await)
                .ms()
                .flatten()
        };
        let limit = self.max_file_bytes(vault).await;
        let d = PasteDraft {
            content,
            secret,
            // §7.3: synced Secret pastes aren't one-time, so every device with auto-copy gets them.
            once: false,
            pinned: false,
            lifetime_ms,
            target,
            title: None,
            source: Some(PasteSource::ClipboardSync),
            page_url: None,
            auto_secret: false,
            lifetime_chosen: true,
            max_file_bytes: Some(limit),
        };
        match self.upload(vault, d).await {
            Ok((h, _)) => {
                tracing::info!(secret, "clipboard sync: sent");
                self.with_ram(|r| {
                    r.known.insert(h.paste_id);
                });
                self.refresh(vault, Mode::Quiet).await;
            }
            Err(e) => tracing::info!(code = ?e.code, "clipboard sync: send failed"),
        }
    }

    async fn vault_sync_loop(&self) {
        loop {
            self.vault_nudge.notified().await;
            tokio::time::sleep(VAULT_DEBOUNCE).await;
            if let Some(d) = self.daemon.upgrade() {
                d.sync_now().await;
            }
        }
    }
}

/// Review M6: `ready` lists when the sequence moved, and whenever the service isn't `Ready` (a
/// reconnect after the server was unavailable carries the same sequence).
fn lists_on_ready(last: Option<u64>, seq: u64, state: PasteServiceState) -> bool {
    last != Some(seq) || state != PasteServiceState::Ready
}

/// The next wait of [`PasteService::unavailable_retry`]: doubled up to 30 s while still
/// unavailable, back to 1 s once it isn't.
fn retry_delay(delay: Duration, state: PasteServiceState) -> Duration {
    if state == PasteServiceState::Unavailable {
        (delay * 2).min(socket::BACKOFF_MAX)
    } else {
        socket::BACKOFF_MIN
    }
}

/// A manual "Send clipboard" whose content §7.3 rules 1–2 mark Secret (`clip_secret`), sent by the
/// user as not Secret: it becomes Secret, and like the auto-Secret rule on send (paste.md §4) also
/// one-time with 10 minutes when the user didn't choose a lifetime. Returns `(secret, once,
/// lifetime)` to apply, `None` when nothing changes.
fn clip_secret_rule(
    clip_secret: bool,
    secret: bool,
    lifetime_chosen: bool,
) -> Option<(bool, bool, Option<u64>)> {
    if !clip_secret || secret {
        return None;
    }
    Some(if lifetime_chosen {
        (true, false, None)
    } else {
        (true, true, Some(pvault_core::paste::SECRET_LIFETIME_MS))
    })
}

/// Reads a file to send (same user, like an attachment): a regular file at most `limit` bytes,
/// checked before reading. Its type: an image by its bytes, else a few known extensions, else
/// `application/octet-stream`.
fn read_file(
    path: &std::path::Path,
    limit: u64,
) -> Result<(String, String, SecretBytes), IpcError> {
    use rustix::fs::{FileType, Mode, OFlags};
    use std::io::Read as _;
    let cant = |e: &dyn std::fmt::Display| bad(format!("can't read the file: {e}"));
    // Review M3: one fd for every check and the read (no check-then-open race). Non-blocking, so
    // a FIFO or a device can't stall the daemon; never a controlling terminal.
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| cant(&e))?;
    let st = rustix::fs::fstat(&fd).map_err(|e| cant(&e))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(bad("not a regular file"));
    }
    let fs = rustix::fs::fstatfs(&fd).map_err(|e| cant(&e))?;
    if is_pseudo_fs(fs.f_type as i64) {
        return Err(bad("not a file on a disk (a system file)"));
    }
    let size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    if size > limit {
        return Err(bad(format!(
            "the file is larger than the paste limit ({})",
            view::fmt_size(limit)
        )));
    }
    let mut f = std::fs::File::from(fd);
    let cap = usize::try_from(size).unwrap_or(usize::MAX);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap.saturating_add(1)));
    (&mut f)
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| cant(&e))?;
    if buf.len() as u64 > limit {
        return Err(bad("the file is larger than the paste limit"));
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let mime = clip::sniff_image(&buf).map_or_else(
        || {
            let ext = path
                .extension()
                .map(|e| e.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            match ext.as_str() {
                "txt" | "md" | "log" | "csv" => "text/plain",
                "pdf" => "application/pdf",
                "zip" => "application/zip",
                "json" => "application/json",
                _ => "application/octet-stream",
            }
            .to_owned()
        },
        str::to_owned,
    );
    Ok((name, mime, SecretBytes::from_slice(&buf)))
}

/// Linux pseudo filesystems (`statfs.f_type`): their "files" are kernel state, not documents, and
/// some (procfs: `environ`, `maps`) hold secrets of the reading process. devtmpfs reports tmpfs's
/// magic (it can't be told from `/tmp` this way); its nodes are refused as not regular files.
fn is_pseudo_fs(f_type: i64) -> bool {
    const PSEUDO: [i64; 20] = [
        0x9fa0,      // proc
        0x6265_6572, // sysfs
        0x6462_6720, // debugfs
        0x7472_6163, // tracefs
        0x7363_6673, // securityfs
        0x0027_e0eb, // cgroup
        0x6367_7270, // cgroup2
        0xcafe_4a11, // bpf
        0x6265_6570, // configfs
        0xde5e_81e4, // efivarfs
        0x6165_676c, // pstore
        0x6573_5543, // fusectl
        0x4249_4e4d, // binfmt_misc
        0xf97c_ff8c, // selinuxfs
        0x1980_0202, // mqueue
        0x6e73_6673, // nsfs
        0x5049_5045, // pipefs
        0x534f_434b, // sockfs
        0x0904_1934, // anon_inode
        0x1cd1,      // devpts
    ];
    PSEUDO.contains(&f_type)
}

/// Writes a saved file: created new (never overwrites), mode 0600.
fn write_new(path: &std::path::Path, bytes: SecretBytes) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes.expose_secret())?;
    f.sync_all()
}

impl<T: DaemonTransport> PasteHook for PasteService<T> {
    fn handle(&self, caller: PasteCaller, request: Request) -> PasteFuture<'_> {
        Box::pin(self.dispatch(caller, request))
    }

    fn state(&self) -> PasteServiceState {
        lock(&self.inner).state
    }

    fn change_seq(&self) -> u64 {
        self.changes.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn sync_status(&self) -> Option<PasteSyncStatus> {
        PasteService::sync_status(self)
    }

    fn pause_sync(&self, seconds: u64) {
        self.pause(seconds);
    }

    fn after_mp_change(&self) {
        let Some(s) = lock(&self.inner).settings.clone() else {
            return;
        };
        let g = self.settings_gen.load(std::sync::atomic::Ordering::SeqCst);
        if g == 0 {
            return;
        }
        let Ok(vault) = self.vault() else { return };
        // The record already holds `g`: the same generation under the new `KEK`.
        tokio::spawn(async move {
            if let Err(e) = vault
                .write_anchored(settings::FILE, settings::LABEL, g, &s.body())
                .await
            {
                tracing::warn!(error = %e.message, "paste settings not re-tagged");
            }
        });
    }
}

/// The socket's view of the service for one unlock.
struct Host<T: DaemonTransport> {
    svc: Arc<PasteService<T>>,
    vault: Arc<Vault<T>>,
}

impl<T: DaemonTransport> Host<T> {
    fn last_seq(&self) -> Option<u64> {
        self.svc
            .with_ram(|r| r.list.as_ref().map(|l| l.seq))
            .flatten()
    }
}

impl<T: DaemonTransport> SocketHost for Host<T> {
    fn auth(&self) -> BoxFut<'_, Option<Zeroizing<String>>> {
        Box::pin(async move {
            let mut c = self.vault.client().await;
            // Refreshes the token when it is near its end (api §4.8).
            let _ = c.ensure_fresh().await;
            c.paste_ws_auth_message().ok()
        })
    }

    fn on_ready(&self, seq: u64) -> BoxFut<'_, ()> {
        Box::pin(async move {
            let state = lock(&self.svc.inner).state;
            if lists_on_ready(self.last_seq(), seq, state) {
                self.svc.refresh(&self.vault, Mode::Quiet).await;
            }
        })
    }

    fn on_paste(&self, seq: u64) -> BoxFut<'_, ()> {
        Box::pin(async move {
            if self.last_seq().is_none_or(|s| seq > s) {
                self.svc.refresh(&self.vault, Mode::Live).await;
            }
        })
    }

    fn on_vault(&self) {
        self.svc.vault_nudge.notify_one();
    }

    fn refresh_token(&self) -> BoxFut<'_, bool> {
        Box::pin(async move {
            let mut c = self.vault.client().await;
            match c.refresh().await {
                Ok(()) => true,
                Err(e) => {
                    let _ = self.vault.note_error(&c, &e).await;
                    drop(c);
                    if let Ok(d) = self.svc.daemon() {
                        d.check_alive(&self.vault);
                    }
                    false
                }
            }
        })
    }

    fn not_allowed(&self) -> BoxFut<'_, ()> {
        Box::pin(async move {
            // The normal path: a sync finds out whether the session is gone (and locks if so).
            if let Ok(d) = self.svc.daemon() {
                d.sync_now().await;
            }
        })
    }

    fn connected(&self, up: bool) {
        let changed = {
            let mut i = lock(&self.svc.inner);
            std::mem::replace(&mut i.live, up) != up
        };
        if changed {
            self.svc.changed();
        }
    }

    fn poll(&self) -> BoxFut<'_, ()> {
        Box::pin(self.svc.refresh(&self.vault, Mode::Quiet))
    }
}

#[cfg(test)]
mod file_tests {
    use super::*;

    /// Review M6: `ready` lists when the service isn't `Ready`, even with the same sequence; the
    /// retry while unavailable backs off to 30 s and starts over once it recovers.
    #[test]
    fn unavailable_doesnt_strand() {
        use PasteServiceState as S;
        assert!(lists_on_ready(Some(3), 3, S::Unavailable));
        assert!(lists_on_ready(Some(3), 3, S::Starting));
        assert!(!lists_on_ready(Some(3), 3, S::Ready));
        assert!(lists_on_ready(Some(3), 4, S::Ready));
        assert!(lists_on_ready(None, 0, S::Ready));
        let mut d = socket::BACKOFF_MIN;
        let mut seen = vec![];
        for _ in 0..7 {
            d = retry_delay(d, S::Unavailable);
            seen.push(d.as_secs());
        }
        assert_eq!(seen, [2, 4, 8, 16, 30, 30, 30]);
        assert_eq!(retry_delay(d, S::Ready), socket::BACKOFF_MIN);
    }

    const LIMIT: u64 = 1024;

    fn err(r: Result<(String, String, SecretBytes), IpcError>) -> String {
        match r {
            Ok(_) => panic!("read"),
            Err(e) => e.message,
        }
    }

    /// Review M3: only regular files on a real filesystem, checked and read through one fd.
    #[test]
    fn read_file_takes_regular_files_only() {
        let dir = tempfile::tempdir().unwrap();
        let ok = dir.path().join("synthetic.txt");
        std::fs::write(&ok, b"synthetic").unwrap();
        let (name, mime, bytes) = read_file(&ok, LIMIT).unwrap();
        assert_eq!(
            (name.as_str(), mime.as_str()),
            ("synthetic.txt", "text/plain")
        );
        assert_eq!(bytes.expose_secret(), b"synthetic");
        // Oversize: refused by the size of the opened file.
        let big = dir.path().join("big.bin");
        std::fs::write(&big, vec![0u8; LIMIT as usize + 1]).unwrap();
        assert!(err(read_file(&big, LIMIT)).contains("larger"));
        // A FIFO: never blocks, refused.
        let fifo = dir.path().join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert!(err(read_file(&fifo, LIMIT)).contains("not a regular file"));
        // procfs: refused (it holds this process's own state).
        for p in ["/proc/self/status", "/proc/self/environ", "/proc/self/maps"] {
            let e = err(read_file(std::path::Path::new(p), LIMIT));
            assert!(
                e.contains("system file") || e.contains("can't read"),
                "{p}: {e}"
            );
        }
        // A directory, a device.
        assert!(err(read_file(dir.path(), LIMIT)).contains("not a regular file"));
        assert!(err(read_file(std::path::Path::new("/dev/null"), LIMIT)).contains("not a regular"));
        // A symlink is checked as what it points to when opened: retargeted at procfs, refused.
        let link = dir.path().join("link.txt");
        std::os::unix::fs::symlink(&ok, &link).unwrap();
        assert!(read_file(&link, LIMIT).is_ok());
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("/proc/self/status", &link).unwrap();
        assert!(err(read_file(&link, LIMIT)).contains("system file"));
        assert!(is_pseudo_fs(0x9fa0) && is_pseudo_fs(0x6265_6572));
        assert!(!is_pseudo_fs(0xef53), "ext4");
    }
}
